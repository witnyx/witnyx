package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.Callable;

import static org.assertj.core.api.Assertions.assertThat;

class MainTest {

    private static final Map<String, String> CLAUDE_CODE = Map.of("CLAUDECODE", "1");
    private static final String ISSUES_HINT = "please report this at https://github.com/witnyx/witnyx/issues";

    @TempDir
    Path dir;

    @Test
    void versionCommandPrintsTheVersion() {
        StringWriter out = new StringWriter();
        CommandLine cmd = Main.commandLine(CliHarness.plain());
        cmd.setOut(new PrintWriter(out));

        int exitCode = cmd.execute("version", "--cache-dir", dir.toString());

        assertThat(exitCode).isZero();
        assertThat(out.toString()).startsWith("witnyx ");
    }

    @Test
    void everyCommandPrintsTheRootVersionForVersionAndDashV() {
        try (CliHarness harness = new CliHarness(dir)) {
            CliHarness.Run root = harness.run("--version");
            assertThat(root.exitCode()).isZero();
            assertThat(root.out()).startsWith("witnyx ");

            for (String path : new String[] {"check", "diff", "upload", "init", "mcp", "cache", "cache update",
                    "vex", "vex export", "vex import", "schema", "version"}) {
                for (String flag : new String[] {"--version", "-V"}) {
                    CliHarness.Run run = harness.run((path + " " + flag).split(" "));
                    assertThat(run.exitCode()).as(path + " " + flag).isZero();
                    assertThat(run.out()).as(path + " " + flag).isEqualTo(root.out());
                }
            }
        }
    }

    @Test
    void unknownCommandIsAUsageError() {
        CommandLine cmd = Main.commandLine(CliHarness.plain());
        cmd.setErr(new PrintWriter(new StringWriter()));

        assertThat(cmd.execute("nonsense")).isEqualTo(2);
    }

    /** A command with --agent that always fails unexpectedly. */
    @Command(name = "boom")
    static final class Boom implements Callable<Integer> {

        @Option(names = "--agent", negatable = true)
        Boolean agent;

        @Override
        public Integer call() {
            throw new IllegalStateException("boom");
        }
    }

    /** A command without --agent that always fails unexpectedly. */
    @Command(name = "quiet-boom")
    static final class QuietBoom implements Callable<Integer> {

        @Override
        public Integer call() {
            throw new IllegalStateException("boom");
        }
    }

    /** Prints the MARKER variable of the Environment that Main's factory handed it. */
    @Command(name = "marker")
    static final class Marker implements Callable<Integer> {

        private final Environment environment;

        @Spec
        CommandSpec spec;

        Marker(Environment environment) {
            this.environment = environment;
        }

        @Override
        public Integer call() {
            spec.commandLine().getOut().print(environment.variables().get("MARKER"));
            spec.commandLine().getOut().flush();
            return 0;
        }
    }

    /** Runs {@code args} on Main's command line with one more subcommand, given as a class or an instance. */
    private static CliHarness.Run run(Environment environment, Object subcommand, String... args) {
        CommandLine cmd = Main.commandLine(environment);
        cmd.addSubcommand(subcommand);
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        PrintWriter outWriter = new PrintWriter(out);
        PrintWriter errWriter = new PrintWriter(err);
        cmd.setOut(outWriter); // after addSubcommand, so the new command prints here too
        cmd.setErr(errWriter);
        int exitCode = cmd.execute(args);
        outWriter.flush();
        errWriter.flush();
        return new CliHarness.Run(exitCode, out.toString(), err.toString());
    }

    @Test
    void theFactoryHandsTheEnvironmentToEveryCommandThatTakesOne() {
        CliHarness.Run run = run(CliHarness.env(Map.of("MARKER", "from the test")), Marker.class, "marker");

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEqualTo("from the test");
    }

    @Test
    void anUnexpectedExceptionIsInternalWithoutAStackTrace() {
        CliHarness.Run run = run(CliHarness.plain(), new Boom(), "boom");

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.out()).isEmpty();
        assertThat(run.err().lines().toList()).containsExactly(
                "error WX-INTERNAL: java.lang.IllegalStateException: boom", "hint: " + ISSUES_HINT);
    }

    @Test
    void anAgentGetsTheInternalErrorAsTheOnlyDocumentOnStandardOutput() throws IOException {
        CliHarness.Run run = run(CliHarness.env(CLAUDE_CODE), new Boom(), "boom");

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode error = AgentModeTest.onlyDocument(run.out()).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-INTERNAL");
        assertThat(error.path("message").asText()).isEqualTo("java.lang.IllegalStateException: boom");
        assertThat(error.path("hint").asText()).isEqualTo(ISSUES_HINT);
        assertThat(run.err().lines().toList())
                .containsExactly("witnyx: error WX-INTERNAL: java.lang.IllegalStateException: boom");
    }

    @Test
    void noAgentAndCommandsWithoutAgentModeKeepTheText() {
        CliHarness.Run refused = run(CliHarness.env(CLAUDE_CODE), new Boom(), "boom", "--no-agent");
        CliHarness.Run quiet = run(CliHarness.env(CLAUDE_CODE), new QuietBoom(), "quiet-boom");

        assertThat(refused.out()).isEmpty();
        assertThat(refused.err()).startsWith("error WX-INTERNAL: java.lang.IllegalStateException: boom");
        assertThat(quiet.out()).isEmpty();
        assertThat(quiet.err()).startsWith("error WX-INTERNAL: java.lang.IllegalStateException: boom");
    }
}
