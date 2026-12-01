package com.witnyx.cli;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import picocli.CommandLine;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Agent mode for check (spec §12.2 and §16; Plan 3B rulings 4 to 7 and 20), always through CliHarness. */
class AgentModeTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Map<String, String> CLAUDE_CODE = Map.of("CLAUDECODE", "1");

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

    /**
     * Standard output holds exactly one JSON document and then only whitespace (spec §12.2), and the document
     * matches its schema: the report's, or the error document's.
     */
    static JsonNode onlyDocument(String stdout) throws IOException {
        JsonNode document;
        try (JsonParser parser = MAPPER.createParser(stdout)) {
            document = MAPPER.readTree(parser);
            assertThat(document).as("one JSON document on standard output").isNotNull();
            assertThat(parser.nextToken()).as("nothing but whitespace after the document").isNull();
        }
        boolean report = Report.SCHEMA.equals(document.path("schema").asText());
        SchemaAssert.assertValid(Schemas.resource(report ? "report" : "error"), stdout);
        return document;
    }

    private Path sbom() {
        return TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
    }

    /** check on {@code sbom} with {@code args}, under Claude Code. */
    private CliHarness.Run agent(Path sbom, String... args) {
        return cli.run(CliHarness.env(CLAUDE_CODE), cli.checkArgs(check(sbom, args)));
    }

    /** check on {@code sbom} with {@code args}, with no variables at all. */
    private CliHarness.Run human(Path sbom, String... args) {
        return cli.run(cli.checkArgs(check(sbom, args)));
    }

    private static String[] check(Path sbom, String... args) {
        List<String> all = new ArrayList<>(List.of("check", sbom.toString()));
        all.addAll(List.of(args));
        return all.toArray(String[]::new);
    }

    /** checkedAt, and awareAt, which copies it, differ between runs. */
    private static String withoutTime(String json) throws IOException {
        String checkedAt = MAPPER.readTree(json).path("checkedAt").asText();
        assertThat(checkedAt).isNotEmpty();
        return json.replace(checkedAt, "<checkedAt>");
    }

    static Stream<Arguments> callers() {
        return Stream.of(
                Arguments.of(Map.of(), List.of(), "human", null, null),
                Arguments.of(Map.of("CI", "true"), List.of(), "ci", null, "env:CI"),
                Arguments.of(Map.of("GITHUB_ACTIONS", "true", "CI", "true"), List.of(), "ci", "github-actions",
                        "env:GITHUB_ACTIONS"),
                Arguments.of(CLAUDE_CODE, List.of(), "agent", "claude-code", "env:CLAUDECODE"),
                Arguments.of(Map.of(), List.of("--agent"), "agent", null, "flag:--agent"));
    }

    @ParameterizedTest
    @MethodSource("callers")
    void theReportRecordsWhoRanTheCheck(Map<String, String> variables, List<String> flags, String type, String name,
                                        String detectedBy) throws IOException {
        Path report = dir.resolve("out/report.json");
        List<String> args = new ArrayList<>(flags);
        args.addAll(List.of("--output", "json=" + report));

        CliHarness.Run run = cli.run(CliHarness.env(variables), cli.checkArgs(check(sbom(), args.toArray(String[]::new))));

        assertThat(run.exitCode()).isEqualTo(1);
        JsonNode written = MAPPER.readTree(report.toFile());
        JsonNode caller = written.path("caller");
        assertThat(caller.path("type").asText()).isEqualTo(type);
        assertThat(caller.has("name") ? caller.path("name").asText() : null).isEqualTo(name);
        assertThat(caller.has("detectedBy") ? caller.path("detectedBy").asText() : null).isEqualTo(detectedBy);
        if (type.equals("agent")) {
            assertThat(onlyDocument(run.out())).isEqualTo(written);
            assertThat(written.path("agentNotes")).extracting(JsonNode::asText)
                    .containsExactlyElementsOf(AgentNotes.STANDARD);
        } else {
            assertThat(run.out()).startsWith("Witnyx release security check");
            assertThat(written.path("agentNotes")).isEmpty();
        }
    }

    @Test
    void theReportIsTheOnlyDocumentOnStandardOutput() throws IOException {
        Path report = dir.resolve("out/report.json");

        CliHarness.Run run = agent(sbom(), "--output", "json=" + report);

        assertThat(run.exitCode()).isEqualTo(1);
        JsonNode document = onlyDocument(run.out());
        assertThat(document.path("schema").asText()).isEqualTo(Report.SCHEMA);
        // The file is UTF-8 and standard output ASCII; both hold the same report.
        assertThat(MAPPER.readTree(report.toFile())).isEqualTo(document);
    }

    @Test
    void anErrorDuringTheRunIsTheOnlyDocumentOnStandardOutput() throws IOException {
        Path broken = Files.writeString(dir.resolve("bom.json"), "{ not json");

        CliHarness.Run run = agent(broken);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(onlyDocument(run.out()).path("error").path("code").asText()).isEqualTo("WX-SBOM-PARSE");
        List<String> lines = run.err().lines().toList();
        assertThat(lines).hasSize(1);
        assertThat(lines.getFirst()).startsWith("witnyx: error WX-SBOM-PARSE: " + broken + " is not valid JSON");
    }

    @Test
    void anUnknownOptionIsTheOnlyDocumentOnStandardOutput() throws IOException {
        CliHarness.Run run = agent(sbom(), "--bogus");

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode error = onlyDocument(run.out()).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("Unknown option: '--bogus'");
        assertThat(error.path("hint").asText()).isEqualTo("Run witnyx check --help to see the options.");
        assertThat(run.err().lines().toList()).containsExactly("witnyx: error WX-CONFIG: Unknown option: '--bogus'");
    }

    @Test
    void aMissingSbomIsTheOnlyDocumentOnStandardOutput() throws IOException {
        CliHarness.Run none = cli.run(CliHarness.env(CLAUDE_CODE), cli.checkArgs("check"));
        CliHarness.Run missing = agent(dir.resolve("missing.json"));

        for (CliHarness.Run run : List.of(none, missing)) {
            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(onlyDocument(run.out()).path("error").path("code").asText()).isEqualTo("WX-SBOM-NOT-FOUND");
            assertThat(run.err().lines().toList()).hasSize(1);
        }
    }

    @Test
    void standardOutputIsPrintableAsciiWhateverTheSbomHolds() throws IOException {
        // Raw in the SBOM: e with an accent, a right-to-left override, a zero-width joiner, an emoji outside the
        // Basic Multilingual Plane, DEL and a line separator. The escape character comes in as a JSON escape.
        String raw = "caf" + (char) 0xE9 + " " + (char) 0x202E + "txt.exe" + (char) 0x200D
                + Character.toString(0x1F600) + (char) 0x7F + (char) 0x2028;
        String json = TestResources.text("/sboms/cyclonedx-1.6-minimal.json")
                .replace("\"name\": \"my-app\"", "\"name\": \"" + raw + "\\" + "u001b[31m\"");
        Path sbom = Files.writeString(dir.resolve("bom.json"), json);

        CliHarness.Run run = agent(sbom);

        assertThat(run.exitCode()).isEqualTo(1);
        assertThat(run.out().chars().filter(c -> c != '\n' && c != '\r' && (c < 0x20 || c > 0x7E)).boxed().toList())
                .as("characters outside printable ASCII on standard output").isEmpty();
        // Any JSON parser reads the escapes back to the name in the SBOM.
        assertThat(onlyDocument(run.out()).path("product").path("name").asText())
                .isEqualTo(raw + (char) 0x1B + "[31m");
    }

    @Test
    void twoRunsGiveTheSameReportApartFromTheTime() throws IOException {
        Path sbom = sbom();
        agent(sbom); // fills the feed cache, so the next two runs read the same data

        String first = withoutTime(agent(sbom).out());
        String second = withoutTime(agent(sbom).out());

        assertThat(second).isEqualTo(first);
    }

    @Test
    void progressLinesGoToStandardErrorInAgentModeOnly() throws IOException {
        Path sbom = sbom();

        CliHarness.Run agent = agent(sbom);
        CliHarness.Run human = human(sbom);

        int components = onlyDocument(agent.out()).path("sbom").path("componentCount").asInt();
        assertThat(agent.err().lines().toList()).containsExactly(
                "witnyx: checking " + sbom + " (" + components + " components)",
                "witnyx: done: fail, exit code 1");
        assertThat(human.err()).isEmpty();
        assertThat(human.out()).startsWith("Witnyx release security check");
    }

    @Test
    void noAgentBeatsAnAgentVariable() throws IOException {
        Path report = dir.resolve("out/report.json");

        CliHarness.Run run = agent(sbom(), "--no-agent", "--output", "json=" + report);

        assertThat(run.exitCode()).isEqualTo(1);
        assertThat(run.out()).startsWith("Witnyx release security check");
        assertThat(run.err()).isEmpty();
        JsonNode written = MAPPER.readTree(report.toFile());
        assertThat(written.path("caller").path("type").asText()).isEqualTo("human");
        assertThat(written.path("caller").path("detectedBy").asText()).isEqualTo("flag:--no-agent");
        assertThat(written.path("agentNotes")).isEmpty();
    }

    static Stream<Arguments> exitCodes() {
        return Stream.of(
                Arguments.of(List.of("--fail-on", "none"), 0),
                Arguments.of(List.of(), 1),
                Arguments.of(List.of("--offline", "--strict"), 2),
                Arguments.of(List.of("--timeout", "0"), 2),
                Arguments.of(List.of("--timeout", "abc"), 2));
    }

    @ParameterizedTest
    @MethodSource("exitCodes")
    void agentModeKeepsEveryExitCode(List<String> flags, int exitCode) {
        Path sbom = sbom();
        String[] args = flags.toArray(String[]::new);

        assertThat(human(sbom, args).exitCode()).isEqualTo(exitCode);
        assertThat(agent(sbom, args).exitCode()).isEqualTo(exitCode);
    }

    @Test
    void strictOnAnIncompleteRunWritesTheNormalReportWithExitCodeTwo() throws IOException {
        Path report = dir.resolve("out/report.json");

        CliHarness.Run human = human(sbom(), "--offline", "--strict", "--output", "json=" + report);

        assertThat(human.exitCode()).isEqualTo(2);
        assertThat(human.err()).isEmpty();
        String written = Files.readString(report);
        SchemaAssert.assertValid(Schemas.resource("report"), written);
        JsonNode result = MAPPER.readTree(written).path("result");
        assertThat(result.path("complete").asBoolean()).isFalse();
        assertThat(result.path("status").asText()).isEqualTo("incomplete");
        assertThat(result.path("exitCode").asInt()).isEqualTo(2);

        CliHarness.Run agent = agent(sbom(), "--offline", "--strict");

        assertThat(agent.exitCode()).isEqualTo(2);
        JsonNode document = onlyDocument(agent.out());
        assertThat(document.path("schema").asText()).isEqualTo(Report.SCHEMA);
        assertThat(document.path("result").path("exitCode").asInt()).isEqualTo(2);
        assertThat(agent.err().lines().toList()).last().isEqualTo("witnyx: done: incomplete, exit code 2");
    }

    @Test
    void offlineStrictStillExitsOneWhenARuleTriggers() {
        // Offline runs are always incomplete, so --offline --strict never exits 0; a triggered rule still gives 1.
        assertThat(human(sbom(), "--offline", "--strict", "--fail-on", "quality:100").exitCode()).isEqualTo(1);
    }

    @Test
    void theHelpOffersAgentModeAndSaysWhatStrictDoes() {
        assertThat(cli.run("check", "--help").out()).contains("--[no-]agent");

        String strict = String.join(" ", Main.commandLine(CliHarness.plain()).getSubcommands().get("check")
                .getCommandSpec().findOption("--strict").description());
        assertThat(strict)
                .contains("The normal report is still written, with exitCode 2, not the error document.")
                .contains("--offline --strict never exits 0");
    }

    @Test
    void bothSchemasSayWhatStrictDoesToAnIncompleteRun() throws IOException {
        String exitCode = MAPPER.readTree(Schemas.get("report")).path("properties").path("result")
                .path("properties").path("exitCode").path("description").asText();
        String error = MAPPER.readTree(Schemas.get("error")).path("description").asText();

        assertThat(exitCode).contains("not the error document").contains("--offline --strict never gives 0");
        assertThat(error).contains("it writes the normal report, with result.exitCode 2")
                .contains("--offline --strict never exits 0");
    }

    @Test
    void whenTheSecondJsonTargetCannotBeWrittenTheFirstStillGetsTheErrorDocument() throws IOException {
        Path broken = Files.writeString(dir.resolve("bom.json"), "{ not json");
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path first = dir.resolve("first.json");
        Path second = blocker.resolve("second.json");
        String[] outputs = {"--output", "json=" + first, "--output", "json=" + second};

        CliHarness.Run human = human(broken, outputs);

        assertThat(human.exitCode()).isEqualTo(2);
        assertThat(human.err())
                .contains("error WX-SBOM-PARSE")
                .contains("note: the error document was not written: Could not write " + second);
        assertThat(MAPPER.readTree(first.toFile()).path("error").path("code").asText()).isEqualTo("WX-SBOM-PARSE");

        Files.delete(first);
        CliHarness.Run agent = agent(broken, outputs);

        assertThat(agent.exitCode()).isEqualTo(2);
        assertThat(onlyDocument(agent.out()).path("error").path("code").asText()).isEqualTo("WX-SBOM-PARSE");
        assertThat(agent.err()).contains("note: the error document was not written: Could not write " + second);
        assertThat(MAPPER.readTree(first.toFile()).path("error").path("code").asText()).isEqualTo("WX-SBOM-PARSE");
    }

    /** A clock that throws {@code failure}, the way no command-line input can make a run fail. */
    private static Clock failingClock(Throwable failure) {
        return new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                if (failure instanceof Error error) {
                    throw error;
                }
                throw (RuntimeException) failure;
            }
        };
    }

    /** check, with a broken clock, on a command line that has only picocli's default handlers. */
    private CliHarness.Run runWithFailingClock(Environment environment, Error failure, Path json) {
        CheckCommand command = new CheckCommand(environment);
        command.clock = failingClock(failure);
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(command);
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        int exitCode = cmd.execute(cli.checkArgs(sbom().toString(), "--output", "json=" + json));
        return new CliHarness.Run(exitCode, out.toString(), err.toString());
    }

    static Stream<Error> jvmErrors() {
        return Stream.of(new StackOverflowError("boom"), new ExceptionInInitializerError("boom"));
    }

    @ParameterizedTest
    @MethodSource("jvmErrors")
    void aJvmErrorIsTheInternalErrorDocumentInAgentMode(Error failure) throws IOException {
        Path json = dir.resolve("out.json");

        CliHarness.Run run = runWithFailingClock(CliHarness.env(CLAUDE_CODE), failure, json);

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode printed = onlyDocument(run.out());
        assertThat(printed.path("error").path("code").asText()).isEqualTo("WX-INTERNAL");
        assertThat(MAPPER.readTree(json.toFile())).isEqualTo(printed);
        assertThat(run.err()).contains("witnyx: error WX-INTERNAL: " + failure);
    }

    @ParameterizedTest
    @MethodSource("jvmErrors")
    void aJvmErrorIsTheInternalErrorLineForAPerson(Error failure) {
        CliHarness.Run run = runWithFailingClock(CliHarness.plain(), failure, dir.resolve("out.json"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.out()).isEmpty();
        assertThat(run.err()).contains("error WX-INTERNAL: " + failure);
    }

    @Test
    void anOutputWriteFailureGivesOnlyTheErrorDocumentNeverTheReport() throws IOException {
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path ok = dir.resolve("ok.json");

        CliHarness.Run run = agent(sbom(), "--output", "sarif=" + blocker.resolve("x.sarif"), "--output", "json=" + ok);

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode printed = onlyDocument(run.out());
        assertThat(printed.path("error").path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(run.out()).doesNotContain("\"findings\"");
        assertThat(MAPPER.readTree(ok.toFile())).isEqualTo(printed);
    }

    @Test
    void aPersonGetsTheErrorAndItsHintBeforeANoteWithoutThePrefix() throws IOException {
        Path broken = Files.writeString(dir.resolve("bom.json"), "{ not json");
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path unwritable = blocker.resolve("report.json");

        CliHarness.Run run = human(broken, "--output", "json=" + unwritable);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.out()).isEmpty();
        List<String> lines = run.err().lines().toList();
        assertThat(lines).hasSize(3);
        assertThat(lines.get(0)).startsWith("error WX-SBOM-PARSE: " + broken + " is not valid JSON: ");
        assertThat(lines.get(1)).isEqualTo("hint: Check that the file is a complete CycloneDX or SPDX JSON document.");
        assertThat(lines.get(2))
                .startsWith("note: the error document was not written: Could not write " + unwritable + ": ");
    }

    /**
     * Runs {@code args} under Claude Code and returns, for each write to standard output, whether {@code target}
     * existed at that moment.
     */
    private List<Boolean> targetExistedAtEachWrite(Path target, String... args) {
        List<Boolean> seen = new ArrayList<>();
        StringWriter out = new StringWriter() {
            @Override
            public void write(String text, int offset, int length) {
                seen.add(Files.exists(target));
                super.write(text, offset, length);
            }
        };
        CommandLine cmd = Main.commandLine(CliHarness.env(CLAUDE_CODE));
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(new StringWriter()));
        assertThat(cmd.execute(args)).isEqualTo(2);
        return seen;
    }

    @Test
    void theJsonTargetsGetTheErrorDocumentBeforeStandardOutputDoes() throws IOException {
        Path broken = Files.writeString(dir.resolve("bom.json"), "{ not json");
        Path runError = dir.resolve("run/report.json");
        Path parseError = dir.resolve("parse/report.json");

        // An error during the run (CheckCommand) and a rejected argument (ParseErrorHandler), as on the success path.
        assertThat(targetExistedAtEachWrite(runError,
                cli.checkArgs("check", broken.toString(), "--output", "json=" + runError)))
                .isNotEmpty().containsOnly(true);
        assertThat(targetExistedAtEachWrite(parseError,
                cli.checkArgs("check", broken.toString(), "--bogus", "--output", "json=" + parseError)))
                .isNotEmpty().containsOnly(true);
    }

    @Test
    void inAgentModeTheNoteStartsWithThePrefixLikeEveryOtherLine() throws IOException {
        Path broken = Files.writeString(dir.resolve("bom.json"), "{ not json");
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path unwritable = blocker.resolve("report.json");

        CliHarness.Run runError = agent(broken, "--output", "json=" + unwritable);
        CliHarness.Run parseError = agent(broken, "--bogus", "--output", "json=" + unwritable);

        for (CliHarness.Run run : List.of(runError, parseError)) {
            assertThat(run.exitCode()).isEqualTo(2);
            assertThat(onlyDocument(run.out()).has("error")).isTrue();
            List<String> lines = run.err().lines().toList();
            assertThat(lines).hasSize(2);
            assertThat(lines.get(0)).startsWith(
                    "witnyx: note: the error document was not written: Could not write " + unwritable + ": ");
            assertThat(lines.get(1)).startsWith("witnyx: error ");
        }
    }
}
