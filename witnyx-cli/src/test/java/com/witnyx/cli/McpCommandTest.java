package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.Schemas;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code witnyx mcp} through {@link Main#commandLine(Environment)}, as a client runs it: requests on standard
 * input, JSON-RPC on standard output (spec §12.5, Plan 5 ruling 5).
 */
@Timeout(value = 2, unit = TimeUnit.MINUTES)
class McpCommandTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** The line on standard error when the SDK ends the session before standard input closes. */
    private static final String SESSION_ENDED = "witnyx: The MCP session ended before standard input closed. "
            + "The server ends it after a line that is not JSON-RPC, or when a request to the client, such as "
            + "roots/list, fails.";

    /** The variable that names the home folder: USERPROFILE on Windows, HOME elsewhere. */
    private static final String HOME = File.separatorChar == '\\' ? "USERPROFILE" : "HOME";

    @TempDir
    Path dir;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private PrintStream originalOut;

    @BeforeEach
    void keepSystemOut() {
        originalOut = System.out;
    }

    @AfterEach
    void restoreSystemOut() {
        System.setOut(originalOut);
        executor.shutdownNow();
    }

    /** A running {@code mcp} command: its client, exit code, System.out, and what picocli's writers received. */
    private record Session(McpTestClient client, Future<Integer> exitCode, PrintStream stdout, StringWriter out,
                           StringWriter err) {
    }

    /**
     * Starts {@code witnyx mcp args} on its own thread. Standard input is a pipe from the client; System.out is
     * a pipe to it, as the process's standard output would be.
     */
    private Session start(String... args) throws IOException {
        PipedOutputStream requests = new PipedOutputStream();
        PipedInputStream stdin = new PipedInputStream(requests, 1 << 16);
        PipedOutputStream stdout = new PipedOutputStream();
        PipedInputStream responses = new PipedInputStream(stdout, 1 << 16);
        PrintStream systemOut = new PrintStream(stdout, true);
        System.setOut(systemOut);
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        CommandLine cmd = Main.commandLine(CliHarness.env(Map.of(), stdin));
        cmd.setOut(new PrintWriter(out, true));
        cmd.setErr(new PrintWriter(err, true));
        Future<Integer> exitCode = executor.submit(() -> cmd.execute(args));
        return new Session(McpTestClient.connect(requests, responses, null), exitCode, systemOut, out, err);
    }

    @Test
    void servesOnStandardInputAndOutputUntilTheClientClosesIt() throws Exception {
        Session session = start("mcp", "--repo-dir", dir.toString(), "--cache-dir", dir.resolve("cache").toString());
        McpTestClient client = session.client();

        JsonNode initialized = client.initialize("test-client");
        JsonNode tools = client.listTools();
        JsonNode schema = client.call("get_report_schema", Map.of("name", "init"));
        List<String> lines = client.lines();
        client.close();

        assertThat(session.exitCode().get(30, TimeUnit.SECONDS)).isZero();
        assertThat(initialized.path("serverInfo").path("name").asText()).isEqualTo("witnyx");
        assertThat(tools.path("tools").findValuesAsText("name")).contains("get_report_schema");
        assertThat(schema.path("content").get(0).path("text").asText()).isEqualTo(Schemas.get("init"));
        assertThat(lines).hasSize(3);
        for (String line : lines) {
            assertThat(line.chars()).as(line).allMatch(c -> c >= 0x20 && c < 0x7F);
            assertThat(MAPPER.readTree(line).path("jsonrpc").asText()).isEqualTo("2.0");
        }
        assertThat(session.out().toString()).isEmpty();
        assertThat(session.err().toString()).isEmpty();
        assertThat(System.out).isSameAs(session.stdout());
    }

    /**
     * The SDK stops reading after a line that is not JSON-RPC; the command then ends instead of hanging, and says on
     * standard error that the session ended before standard input closed.
     */
    @Test
    void aLineThatIsNotJsonEndsTheSessionWithOneLineOnStandardError() throws Exception {
        Session session = start("mcp", "--repo-dir", dir.toString(), "--cache-dir", dir.resolve("cache").toString());
        session.client().initialize("test-client");

        session.client().send("this is not json");

        assertThat(session.exitCode().get(30, TimeUnit.SECONDS)).isZero();
        assertThat(session.err().toString()).isEqualTo(SESSION_ENDED + System.lineSeparator());
        assertThat(session.out().toString()).isEmpty();
        session.client().close();
    }

    /**
     * On notifications/roots/list_changed the SDK asks the client for roots/list. SDK 2.1.0 ends the session when
     * the client answers with an error, and offers no way to ignore roots changes; the command says so on standard
     * error and exits 0, as at the end of input.
     */
    @Test
    void aRefusedRootsListEndsTheSessionWithOneLineOnStandardError() throws Exception {
        Session session = start("mcp", "--repo-dir", dir.toString(), "--cache-dir", dir.resolve("cache").toString());
        McpTestClient client = session.client();
        client.onRequest("roots/list", params -> new McpTestClient.ErrorAnswer(-32603, "no roots here"));
        client.initialize("test-client");

        client.notify("notifications/roots/list_changed");
        JsonNode asked = client.awaitRequest("roots/list");

        assertThat(asked.path("id").isTextual()).isTrue();
        assertThat(session.exitCode().get(30, TimeUnit.SECONDS)).isZero();
        assertThat(session.err().toString()).isEqualTo(SESSION_ENDED + System.lineSeparator());
        assertThat(session.out().toString()).isEmpty();
        client.close();
    }

    /** A standard input that fails ends the session; the line names the reason, as outside text. */
    @Test
    void aStandardInputThatCannotBeReadEndsTheSessionWithItsReason() {
        InputStream failing = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("device gone" + (char) 0x1B + "[31m");
            }
        };
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run(CliHarness.env(Map.of(), failing), "mcp", "--repo-dir", dir.toString(),
                    "--cache-dir", dir.resolve("cache").toString());

            assertThat(run.exitCode()).isZero();
            assertThat(run.out()).isEmpty();
            assertThat(run.err().lines().toList()).containsExactly("witnyx: The MCP session ended: standard "
                    + "input could not be read (device gone" + "\\" + "u001b[31m).");
        }
    }

    /**
     * The home folder confines nothing (Plan 5 ruling 12): some clients start servers there. It is taken from the
     * command's environment and compared by real path, so a link to it is refused too.
     */
    @Test
    void theHomeFolderIsRefusedAsTheRoot() throws IOException {
        Path home = Files.createDirectory(dir.resolve("home"));
        Path link = Files.createSymbolicLink(dir.resolve("home-link"), home);
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run(CliHarness.env(Map.of(HOME, link.toString())), "mcp",
                    "--repo-dir", home.toString(), "--cache-dir", dir.resolve("cache").toString());

            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(run.out()).isEmpty();
            assertThat(run.err().lines().toList()).containsExactly(
                    "error WX-CONFIG: witnyx mcp needs a repository folder; " + home.toRealPath()
                            + " is the home folder.",
                    "hint: Pass --repo-dir with the repository the agent works on.");
        }
    }

    @Test
    void aFolderBelowTheHomeFolderIsAccepted() throws IOException {
        Path home = Files.createDirectory(dir.resolve("home"));
        Path repo = Files.createDirectory(home.resolve("repo"));
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run(CliHarness.env(Map.of(HOME, home.toString())), "mcp",
                    "--repo-dir", repo.toString(), "--cache-dir", dir.resolve("cache").toString());

            assertThat(run.exitCode()).isZero(); // standard input is empty: the session ends at once, quietly
            assertThat(run.out()).isEmpty();
            assertThat(run.err()).isEmpty();
        }
    }

    /** A folder that contains the home folder, such as /Users or /home, holds every user's files: it is refused too. */
    @Test
    void aFolderThatContainsTheHomeFolderIsRefusedAsTheRoot() throws IOException {
        Path users = Files.createDirectory(dir.resolve("users"));
        Path home = Files.createDirectory(users.resolve("me"));
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run(CliHarness.env(Map.of(HOME, home.toString())), "mcp",
                    "--repo-dir", users.toString(), "--cache-dir", dir.resolve("cache").toString());

            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(run.out()).isEmpty();
            assertThat(run.err().lines().toList()).containsExactly(
                    "error WX-CONFIG: witnyx mcp needs a repository folder; " + users.toRealPath()
                            + " contains the home folder.",
                    "hint: Pass --repo-dir with the repository the agent works on.");
        }
    }

    /**
     * Audit 2026-12-02: a client may start the server with no HOME at all. The account's home folder, as Java knows
     * it, is refused then too. Nothing is read or written before the refusal.
     */
    @Test
    void withoutTheVariableTheAccountsHomeFolderIsStillRefused() throws IOException {
        Path home = Path.of(System.getProperty("user.home")).toRealPath();
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run(CliHarness.env(Map.of()), "mcp",
                    "--repo-dir", home.toString(), "--cache-dir", dir.resolve("cache").toString());

            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(run.err().lines().toList()).containsExactly(
                    "error WX-CONFIG: witnyx mcp needs a repository folder; " + home + " is the home folder.",
                    "hint: Pass --repo-dir with the repository the agent works on.");
        }
    }

    /** The working folder of a client that starts servers in the file-system root, or --repo-dir naming it. */
    @Test
    void theFileSystemRootIsRefusedAsTheRoot() throws IOException {
        Path root = dir.toRealPath().getRoot();
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run("mcp", "--repo-dir", root.toString(),
                    "--cache-dir", dir.resolve("cache").toString());

            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(run.out()).isEmpty();
            assertThat(run.err().lines().toList()).containsExactly(
                    "error WX-CONFIG: witnyx mcp needs a repository folder; " + root
                            + " is the file-system root.",
                    "hint: Pass --repo-dir with the repository the agent works on.");
        }
    }

    @Test
    void aTestUrlThatIsNotLoopbackIsAConfigErrorOnStandardError() {
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run("mcp", "--osv-url", "https://example.com/", "--repo-dir", dir.toString());

            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(run.out()).isEmpty();
            assertThat(run.err().lines().toList()).containsExactly(
                    "error WX-CONFIG: --osv-url accepts only a loopback address; it exists for tests.",
                    "hint: Leave out --osv-url; without it Witnyx uses the public service.");
        }
    }

    @Test
    void aTimeoutBelowOneSecondIsAConfigError() {
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run("mcp", "--timeout", "0", "--repo-dir", dir.toString());

            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(run.out()).isEmpty();
            assertThat(run.err()).startsWith("error WX-CONFIG: --timeout must be at least 1 second.");
        }
    }
}
