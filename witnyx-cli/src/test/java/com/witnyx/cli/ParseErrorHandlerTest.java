package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Arguments picocli rejects still give the error document (Plan 3B ruling 19), always through CliHarness. */
class ParseErrorHandlerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String TIMEOUT_MESSAGE = "Invalid value for option '--timeout': 'abc' is not an int";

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

    private Path sbom() {
        return TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
    }

    /** The error in a written error document, after checking the document against its schema. */
    private static JsonNode errorIn(Path file) throws IOException {
        String document = Files.readString(file);
        SchemaAssert.assertValid(Schemas.resource("error"), document);
        return MAPPER.readTree(document).path("error");
    }

    @Test
    void writesTheErrorDocumentToJsonTargetsGivenEitherWay() throws IOException {
        Path spaced = dir.resolve("spaced/report.json");
        Path attached = dir.resolve("attached/report.json");

        // "json=" has no path: OutputTargets refuses it, so it is skipped and the others are still written.
        CliHarness.Run run = cli.run(cli.checkArgs("check", sbom().toString(), "--output", "json=" + spaced,
                "--output=json=" + attached, "--output", "json=", "--timeout", "abc"));

        assertThat(run.exitCode()).isEqualTo(2);
        for (Path target : List.of(spaced, attached)) {
            JsonNode error = errorIn(target);
            assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
            assertThat(error.path("message").asText()).isEqualTo(TIMEOUT_MESSAGE);
            assertThat(error.path("hint").asText()).isEqualTo("Run witnyx check --help to see the options.");
            assertThat(error.path("retryable").asBoolean()).isFalse();
        }
        // A person still gets picocli's message and usage, on standard error only.
        assertThat(run.err()).contains(TIMEOUT_MESSAGE).contains("Usage:");
        assertThat(run.out()).isEmpty();
    }

    @Test
    void anAgentAlsoGetsTheErrorDocumentOnStandardOutput() throws IOException {
        Path report = dir.resolve("report.json");

        CliHarness.Run run = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")),
                cli.checkArgs("check", sbom().toString(), "--bogus", "--output", "json=" + report));

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode printed = AgentModeTest.onlyDocument(run.out());
        assertThat(printed.path("error").path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(printed.path("error").path("message").asText()).isEqualTo("Unknown option: '--bogus'");
        assertThat(MAPPER.readTree(report.toFile())).isEqualTo(printed);
        assertThat(run.err().lines().toList()).containsExactly("witnyx: error WX-CONFIG: Unknown option: '--bogus'");
    }

    @Test
    void theAgentFlagsAreReadFromTheRawArguments() throws IOException {
        // picocli stops at the bad --timeout, so the handler reads --agent and --no-agent itself.
        CliHarness.Run flagged = cli.run(cli.checkArgs("check", sbom().toString(), "--agent", "--timeout", "abc"));
        CliHarness.Run refused = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")),
                cli.checkArgs("check", sbom().toString(), "--no-agent", "--timeout", "abc"));

        assertThat(AgentModeTest.onlyDocument(flagged.out()).path("error").path("message").asText())
                .isEqualTo(TIMEOUT_MESSAGE);
        assertThat(refused.out()).isEmpty();
        assertThat(refused.err()).contains(TIMEOUT_MESSAGE).contains("Usage:");
    }

    @Test
    void argumentsAfterTheEndOfOptionsAreNotRead() throws IOException {
        Path before = dir.resolve("before.json");
        Path after = dir.resolve("after.json");

        CliHarness.Run run = cli.run(cli.checkArgs("check", sbom().toString(), "--bogus", "--output", "json=" + before,
                "--", "--output", "json=" + after));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(errorIn(before).path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(after).doesNotExist();
    }

    @Test
    void aSecondJsonTargetThatCannotBeWrittenLeavesTheFirstWithTheDocument() throws IOException {
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path first = dir.resolve("first.json");
        Path second = blocker.resolve("second.json");

        CliHarness.Run run = cli.run(cli.checkArgs("check", sbom().toString(), "--timeout", "abc",
                "--output", "json=" + first, "--output", "json=" + second));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(errorIn(first).path("message").asText()).isEqualTo(TIMEOUT_MESSAGE);
        assertThat(run.err()).contains("note: the error document was not written: Could not write " + second);
    }

    @Test
    void otherCommandsKeepPicocliTextAndWriteNoDocument() {
        Path report = dir.resolve("report.json");

        CliHarness.Run run = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")),
                "schema", "--bogus", "--output", "json=" + report);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.out()).isEmpty();
        assertThat(run.err()).contains("Unknown option");
        assertThat(report).doesNotExist();
    }

    @Test
    void picocliMessagesAreEscapedOnTheTerminal() {
        CliHarness.Run run = cli.run(cli.checkArgs("check", sbom().toString(), "--bogus" + (char) 0x1B + "[31m"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err())
                .contains("Unknown option: '--bogus" + "\\" + "u001b[31m'")
                .doesNotContain("--bogus" + (char) 0x1B);
    }

    @Test
    void aPersonGetsPicocliTextBeforeANoteWithoutThePrefix() throws IOException {
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path unwritable = blocker.resolve("report.json");

        CliHarness.Run run = cli.run(cli.checkArgs("check", sbom().toString(), "--timeout", "abc",
                "--output", "json=" + unwritable));

        assertThat(run.exitCode()).isEqualTo(2);
        List<String> lines = run.err().lines().toList();
        assertThat(lines.getFirst()).contains(TIMEOUT_MESSAGE);
        assertThat(lines.getLast())
                .startsWith("note: the error document was not written: Could not write " + unwritable + ": ");
        assertThat(lines).filteredOn(line -> line.contains("note:")).hasSize(1);
    }
}
