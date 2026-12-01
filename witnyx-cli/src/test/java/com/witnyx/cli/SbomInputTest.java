package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import picocli.CommandLine;

import java.io.IOException;
import java.io.InputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/** The SBOM argument: a path, - for standard input, or nothing to search --repo-dir (Plan 3B rulings 2 and 3). */
class SbomInputTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private CliHarness cli;

    @BeforeEach
    void setUp() {
        cli = new CliHarness(dir);
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    /** The six-character escape TerminalText.safe shows for {@code c}: a backslash, u and four hex digits. */
    private static String escaped(int c) {
        return "\\" + String.format("u%04x", c);
    }

    @Test
    void withoutAnArgumentChecksTheSbomFoundInTheRepoDir() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        Path report = dir.resolve("out/report.json");

        CliHarness.Run run = cli.run(cli.checkArgs("check", "--output", "json=" + report));

        assertThat(run.exitCode()).isEqualTo(1);
        assertThat(run.err()).isEqualTo("witnyx: no SBOM given, using " + sbom + System.lineSeparator());
        assertThat(run.out()).contains("CVE-2021-44228");
        assertThat(MAPPER.readTree(report.toFile()).path("sbom").path("path").asText()).isEqualTo(sbom.toString());
    }

    @Test
    void reportsThatNoSbomWasFoundBeforeAnyNetworkWork() {
        CliHarness.Run run = cli.run(cli.checkArgs("check"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err())
                .contains("error WX-SBOM-NOT-FOUND: No SBOM found in " + dir + ". Looked for bom.json, bom.xml, "
                        + "*.cdx.json, *.cdx.xml, *.spdx.json, target/bom.json, build/reports/bom.json.")
                .contains("hint: Pass the SBOM's path, or - to read it from standard input. "
                        + SbomLoader.GENERATE_HINT);
        assertThat(run.out()).isEmpty();
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void severalMatchesExitTwoAndWriteTheErrorDocument() throws IOException {
        Path app = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "app.cdx.json");
        Path lib = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "lib.cdx.json");
        Path report = dir.resolve("out/report.json");

        CliHarness.Run run = cli.run(cli.checkArgs("check", "--output", "json=" + report));

        assertThat(run.exitCode()).isEqualTo(2);
        String message = "Several SBOMs match *.cdx.json in " + dir + ": " + app + ", " + lib + ".";
        assertThat(run.err())
                .contains("error WX-SBOM-AMBIGUOUS: " + message)
                .contains("hint: Pass the path of the SBOM to check, or - to read it from standard input.");
        String document = Files.readString(report);
        SchemaAssert.assertValid(Schemas.resource("error"), document);
        JsonNode error = MAPPER.readTree(document).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-SBOM-AMBIGUOUS");
        assertThat(error.path("message").asText()).isEqualTo(message);
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void aHostileFileNameInTheMessageIsEscaped() {
        TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "app.cdx.json");
        String hostile = "x" + (char) 0x1B + "[31m" + (char) 0x0A + "::error::forged.cdx.json";
        try {
            Files.writeString(dir.resolve(hostile), "{}");
        } catch (IOException | InvalidPathException e) {
            Assumptions.abort("this file system refuses the name: " + e);
        }

        CliHarness.Run run = cli.run(cli.checkArgs("check"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err())
                .contains("error WX-SBOM-AMBIGUOUS")
                .contains("x" + escaped(0x1B) + "[31m" + escaped(0x0A) + "::error::forged.cdx.json")
                .doesNotContainPattern("[\\p{Cc}&&[^\\n\\r]]");
        assertThat(run.err().lines()).noneMatch(line -> line.stripLeading().startsWith("::"));
    }

    @ParameterizedTest
    @CsvSource({
            "/sboms/cyclonedx-1.6-minimal.json, cyclonedx",
            "/sboms/cyclonedx-1.6-minimal.xml, cyclonedx",
            "/sboms/spdx-2.3-github.json, spdx"})
    void readsEachFormatFromStandardInput(String fixture, String format) throws Exception {
        String sbom = TestResources.text(fixture);
        Path report = dir.resolve("out/report.json");

        CliHarness.Run run = cli.run(CliHarness.env(Map.of(), sbom),
                cli.checkArgs("check", "-", "--fail-on", "none", "--output", "json=" + report));

        assertThat(run.exitCode()).isZero();
        assertThat(run.err()).isEmpty();
        String document = Files.readString(report);
        SchemaAssert.assertValid(Schemas.resource("report"), document);
        JsonNode info = MAPPER.readTree(document).path("sbom");
        assertThat(info.path("format").asText()).isEqualTo(format);
        byte[] bytes = sbom.getBytes(StandardCharsets.UTF_8);
        assertThat(info.path("sha256").asText())
                .isEqualTo(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)));
        // Ruling 3: standard input has no path, so the report leaves sbom.path out.
        assertThat(info.has("path")).isFalse();
    }

    @Test
    void anEmptyStandardInputSaysSo() {
        CliHarness.Run run = cli.run(CliHarness.env(Map.of(), ""), cli.checkArgs("check", "-"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines()).containsExactly(
                "error WX-SBOM-PARSE: standard input is empty.",
                "hint: Check that the SBOM is written completely before Witnyx reads it.");
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void anUnreadableStandardInputIsAParseError() {
        InputStream broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("the pipe broke");
            }
        };

        CliHarness.Run run = cli.run(new Environment(Map.of(), false, "UTF-8", broken), cli.checkArgs("check", "-"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err())
                .contains("error WX-SBOM-PARSE: Could not read standard input: the pipe broke")
                .contains("hint: Pipe a complete SBOM into witnyx check -.");
    }

    @Test
    void aPathTheFileSystemCannotUseIsNotFound() {
        CliHarness.Run run = cli.run(cli.checkArgs("check", "bom" + (char) 0 + ".json"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err())
                .contains("error WX-SBOM-NOT-FOUND: Not a valid SBOM path: bom" + escaped(0) + ".json (")
                .contains("hint: Pass the path of an SBOM file, or - to read it from standard input.");
    }

    @Test
    void theHelpShowsTheSbomAsOptional() {
        CliHarness.Run run = cli.run("check", "--help");

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).contains("[SBOM]");
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void aStandardInputThatNeverEndsStopsAfterTheTimeout() throws IOException {
        CliHarness.Run run;
        Duration took;
        try (PipedOutputStream producer = new PipedOutputStream();
             PipedInputStream stdin = new PipedInputStream(producer)) {
            producer.write("{\"bomFormat\": \"CycloneDX\", ".getBytes(StandardCharsets.UTF_8)); // then nothing more
            long started = System.nanoTime();

            run = cli.run(CliHarness.env(Map.of(), stdin), cli.checkArgs("check", "-", "--timeout", "1"));

            took = Duration.ofNanos(System.nanoTime() - started);
        }

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines()).containsExactly(
                "error WX-TIMEOUT: No SBOM arrived on standard input within 1 second.",
                "hint: Pipe a complete SBOM into witnyx check -, or pass its path instead of -.");
        assertThat(run.out()).isEmpty();
        assertThat(took).isBetween(Duration.ofSeconds(1), Duration.ofSeconds(5));
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void inAgentModeATimeoutOrAnEmptyInputIsTheOnlyDocument() throws IOException {
        Map<String, String> agent = Map.of("CLAUDECODE", "1");
        CliHarness.Run timedOut;
        try (PipedOutputStream producer = new PipedOutputStream();
             PipedInputStream stdin = new PipedInputStream(producer)) {
            timedOut = cli.run(CliHarness.env(agent, stdin), cli.checkArgs("check", "-", "--timeout", "1"));
        }
        CliHarness.Run empty = cli.run(CliHarness.env(agent, ""), cli.checkArgs("check", "-"));

        assertThat(timedOut.exitCode()).isEqualTo(2);
        JsonNode timeout = AgentModeTest.onlyDocument(timedOut.out()).path("error");
        assertThat(timeout.path("code").asText()).isEqualTo("WX-TIMEOUT");
        assertThat(timeout.path("message").asText()).isEqualTo("No SBOM arrived on standard input within 1 second.");
        assertThat(timedOut.err().lines())
                .containsExactly("witnyx: error WX-TIMEOUT: No SBOM arrived on standard input within 1 second.");
        assertThat(empty.exitCode()).isEqualTo(2);
        JsonNode parse = AgentModeTest.onlyDocument(empty.out()).path("error");
        assertThat(parse.path("code").asText()).isEqualTo("WX-SBOM-PARSE");
        assertThat(parse.path("message").asText()).isEqualTo("standard input is empty.");
        assertThat(empty.err().lines()).containsExactly("witnyx: error WX-SBOM-PARSE: standard input is empty.");
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void anArgumentStartingWithAnAtSignIsAPathNotAnArgumentFile() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        // With picocli's @-file expansion, @args.txt would stand for the words in args.txt: the SBOM's path.
        Path argumentFile = Files.writeString(dir.resolve("args.txt"), sbom.toString());

        CliHarness.Run run = cli.run(cli.checkArgs("check", "@" + argumentFile));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines().findFirst())
                .hasValue("error WX-SBOM-NOT-FOUND: SBOM file not found: @" + argumentFile);
        assertThat(cli.server().requests()).isEmpty();
    }

    /** A change to the repository's files. */
    private interface Swap {
        void apply() throws IOException;
    }

    /** Skips the test where the file system cannot make symbolic links. */
    private static void assumeLinks(Path folder) {
        try {
            Files.createSymbolicLink(folder.resolve("probe-link"), folder);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    /**
     * check without an SBOM argument, with {@code swap} run when check names the SBOM it found: after the search
     * and before the read, on the same thread, so the race comes out the same every time.
     */
    private CliHarness.Run checkWithASwapAfterTheSearch(Swap swap) {
        StringWriter err = new StringWriter() {
            private boolean swapped;

            @Override
            public void write(String text, int offset, int length) {
                super.write(text, offset, length);
                if (!swapped && text.contains("no SBOM given")) {
                    swapped = true;
                    try {
                        swap.apply();
                    } catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                }
            }
        };
        StringWriter out = new StringWriter();
        CommandLine cmd = Main.commandLine(CliHarness.plain());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        int exitCode = cmd.execute(cli.checkArgs("check"));
        return new CliHarness.Run(exitCode, out.toString(), err.toString());
    }

    @Test
    void aFolderSwappedForALinkAfterTheSearchIsNotFollowed(@TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("bom.json"), "s3cr3t-token");
        Path target = Files.createDirectories(dir.resolve("target"));
        Path found = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", target, "bom.json");
        assumeLinks(outside);

        // A link on the last part of the path alone would have been followed here (Plan 4A ruling 6).
        CliHarness.Run run = checkWithASwapAfterTheSearch(() -> {
            Files.move(target, dir.resolve("target-moved"));
            Files.createSymbolicLink(target, outside);
        });

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines()).containsExactly(
                "witnyx: no SBOM given, using " + found,
                "error WX-SBOM-NOT-FOUND: " + found + " resolves outside the repository, so it was not read.",
                "hint: A found SBOM is read only when it is a regular file inside the repository. Pass the SBOM's "
                        + "path, or - to read it from standard input.");
        assertThat(run.err()).doesNotContain("s3cr3t");
        assertThat(run.out()).isEmpty();
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void theRefusalNamesAHostileFileSafely(@TempDir Path outside) throws IOException {
        Path secret = Files.writeString(outside.resolve("secret.json"), "s3cr3t-token");
        String hostile = "x" + (char) 0x1B + "[31m.cdx.json";
        try {
            Files.writeString(dir.resolve(hostile), TestResources.text("/sboms/cyclonedx-1.6-minimal.json"));
        } catch (IOException | InvalidPathException e) {
            Assumptions.abort("this file system refuses the name: " + e);
        }
        Path found = dir.resolve(hostile);
        assumeLinks(outside);

        CliHarness.Run run = checkWithASwapAfterTheSearch(() -> {
            Files.delete(found);
            Files.createSymbolicLink(found, secret);
        });

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err())
                .contains("error WX-SBOM-NOT-FOUND: " + dir.resolve("x" + escaped(0x1B) + "[31m.cdx.json")
                        + " resolves outside the repository, so it was not read.")
                .doesNotContainPattern("[\\p{Cc}&&[^\\n\\r]]")
                .doesNotContain("s3cr3t");
    }

    @Test
    void inAgentModeTheProgressLineNamesStandardInputAndCountsTheComponents() throws IOException {
        Map<String, String> agent = Map.of("CLAUDECODE", "1");
        String sbom = TestResources.text("/sboms/cyclonedx-1.6-minimal.json");
        String single = "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"components\": [{\"type\": "
                + "\"library\", \"name\": \"left-pad\", \"version\": \"1.3.0\", \"purl\": \"pkg:npm/left-pad@1.3.0\"}]}";

        CliHarness.Run run = cli.run(CliHarness.env(agent, sbom), cli.checkArgs("check", "-"));
        CliHarness.Run one = cli.run(CliHarness.env(agent, single), cli.checkArgs("check", "-", "--offline"));

        assertThat(run.exitCode()).isEqualTo(1);
        int components = AgentModeTest.onlyDocument(run.out()).path("sbom").path("componentCount").asInt();
        assertThat(run.err().lines()).containsExactly(
                "witnyx: checking standard input (" + components + " components)",
                "witnyx: done: fail, exit code 1");
        assertThat(one.exitCode()).isZero();
        assertThat(AgentModeTest.onlyDocument(one.out()).path("sbom").path("componentCount").asInt()).isEqualTo(1);
        assertThat(one.err().lines()).containsExactly(
                "witnyx: checking standard input (1 component)",
                "witnyx: done: incomplete, exit code 0");
    }

    /** Makes a FIFO (a named pipe) at {@code path} with mkfifo. */
    static Path mkfifo(Path path) throws IOException {
        Process process = new ProcessBuilder("mkfifo", path.toString()).redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try {
            if (!process.waitFor(10, TimeUnit.SECONDS) || process.exitValue() != 0) {
                process.destroyForcibly();
                throw new IOException("mkfifo could not make " + path);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while making " + path, e);
        }
        return path;
    }

    /** Skips the test where mkfifo cannot make a FIFO, as on Windows. */
    static void assumeFifos(Path folder) {
        try {
            Files.delete(mkfifo(folder.resolve("probe-fifo")));
        } catch (IOException e) {
            Assumptions.abort("FIFOs are not supported here: " + e);
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void aFifoSwappedInAfterTheSearchIsRefusedWithoutBlocking() throws IOException {
        Path found = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        assumeFifos(dir);

        // Opening a FIFO blocks until something writes to it; the regular-file check refuses it first.
        CliHarness.Run run = checkWithASwapAfterTheSearch(() -> {
            Files.delete(found);
            mkfifo(found);
        });

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines()).containsExactly(
                "witnyx: no SBOM given, using " + found,
                "error WX-SBOM-NOT-FOUND: " + found + " is not a regular file, so it was not read.",
                "hint: A found SBOM is read only when it is a regular file inside the repository. Pass the SBOM's "
                        + "path, or - to read it from standard input.");
        assertThat(run.out()).isEmpty();
        assertThat(cli.server().requests()).isEmpty();
    }
}
