package com.witnyx.cli;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.cli.mcp.McpContext;
import com.witnyx.cli.mcp.ReportCache;
import com.witnyx.cli.upload.GapStore;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.diff.Diff;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The native binary, run as a process (spec §16, Plan 4A ruling 15). Skipped unless {@code -Dwitnyx.native}
 * names the binary. The feeds are CliHarness's loopback stub, which the hidden URL options accept (ruling 2). An
 * upload goes to a loopback stub of its own, through {@code --api-url}, or {@code WITNYX_API_URL} (Plan U ruling 16).
 *
 * <p>Each process gets an environment without any caller variable, so the machine that runs the tests cannot switch
 * a run to agent or CI mode. Where the JVM gives the same answer, the test compares the two, so missing native-image
 * metadata shows up as a difference. Every bundled resource is read at least once: the eight schemas, the version,
 * the agent list, the BSI profile and the SPDX lists (through the quality section), eol-map.json and the three
 * init templates.
 */
@EnabledIfSystemProperty(named = "witnyx.native", matches = ".+")
@Timeout(value = 2, unit = TimeUnit.MINUTES)
class NativeSmokeTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** How long one process may run. A hang fails the test; the class timeout is only a backstop. */
    private static final long PROCESS_SECONDS = 60;

    /** The only variables a process keeps: what it needs to start on Linux, macOS and Windows. */
    private static final Set<String> KEPT_VARIABLES = Set.of("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR");

    /** A key in the service's format: it may reach the stub in the Authorization header and nowhere else. */
    private static final String KEY = "wxk_NativeSmoke-0123456789_abcdefghijklmnopqrst";
    private static final String DEPLOYS = "/api/v1/deploys";
    private static final String DEPLOY = "0b6f5c2e-6f7d-4d21-9a3c-1f2e3d4c5b6a";
    private static final String SERVICE = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    private static final String COMMIT = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39";

    private static Path binary;

    /** The repository and the working folder of each process; CliHarness keeps its cache here too. */
    @TempDir
    Path dir;

    /** Standard input, output and error of each process, and the report files; outside the repository. */
    @TempDir
    Path io;

    private CliHarness cli;

    /** What one process returned, and what it printed. */
    record Result(int exitCode, String out, String err) {
    }

    @BeforeAll
    static void findTheBinary() {
        binary = Path.of(System.getProperty("witnyx.native")).toAbsolutePath();
        assertThat(binary).as("-Dwitnyx.native must name the native binary").isRegularFile().isExecutable();
    }

    @BeforeEach
    void setUp() {
        cli = new CliHarness(dir);
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    private Result run(String... args) throws IOException, InterruptedException {
        return run(Map.of(), "", args);
    }

    /**
     * Runs the binary in {@link #dir}, with {@code stdin} on standard input and only {@code variables} and
     * {@link #KEPT_VARIABLES} set. Output goes to files, so a full pipe cannot block the process. Both are read as
     * UTF-8; a byte that is not valid UTF-8 becomes a replacement character instead of failing the read.
     */
    private Result run(Map<String, String> variables, String stdin, String... args)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(binary.toString());
        command.addAll(List.of(args));
        Path in = Files.writeString(Files.createTempFile(io, "stdin", ".txt"), stdin);
        Path out = Files.createTempFile(io, "stdout", ".txt");
        Path err = Files.createTempFile(io, "stderr", ".txt");
        ProcessBuilder builder = new ProcessBuilder(command).directory(dir.toFile())
                .redirectInput(in.toFile()).redirectOutput(out.toFile()).redirectError(err.toFile());
        builder.environment().keySet().removeIf(name -> !KEPT_VARIABLES.contains(name.toUpperCase(Locale.ROOT)));
        builder.environment().putAll(variables);
        Process process = builder.start();
        if (!process.waitFor(PROCESS_SECONDS, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("witnyx " + String.join(" ", args) + " did not finish within "
                    + PROCESS_SECONDS + " seconds");
        }
        return new Result(process.exitValue(), text(out), text(err));
    }

    private static String text(Path file) throws IOException {
        return new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
    }

    /** Exactly one JSON document and then only whitespace, ASCII only, valid against {@code schema} (spec §12.2). */
    private static JsonNode onlyDocument(String stdout, String schema) throws IOException {
        assertThat(stdout.chars()).as("ASCII on standard output").allMatch(c -> c < 0x80);
        JsonNode document;
        try (JsonParser parser = MAPPER.createParser(stdout)) {
            document = MAPPER.readTree(parser);
            assertThat(document).as("one JSON document on standard output").isNotNull();
            assertThat(parser.nextToken()).as("nothing but whitespace after the document").isNull();
        }
        SchemaAssert.assertValid(Schemas.resource(schema), stdout);
        return document;
    }

    /**
     * A report without what differs between two runs: the time of the run (checkedAt, which awareAt copies) and the
     * data sources, which the second run reads from the cache that the first one filled.
     */
    private static JsonNode comparable(String report) throws IOException {
        String checkedAt = MAPPER.readTree(report).path("checkedAt").asText();
        assertThat(checkedAt).isNotEmpty();
        ObjectNode document = (ObjectNode) MAPPER.readTree(report.replace(checkedAt, "<checkedAt>"));
        document.remove(List.of("checkedAt", "dataSources"));
        return document;
    }

    private Path sbom() {
        return TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
    }

    @Test
    void versionPrintsTheBundledVersion() throws Exception {
        Result result = run("version", "--cache-dir", cli.cacheDir().toString());

        assertThat(result.exitCode()).isZero();
        assertThat(WitnyxVersion.get()).isNotEqualTo("unknown");
        assertThat(result.out().lines().toList())
                .startsWith("witnyx " + WitnyxVersion.get(), "Cache folder: " + cli.cacheDir());
        assertThat(result.err()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"report", "error", "config", "init", "help", "upload", "diff", "vex"})
    void schemaPrintsTheBundledSchemaUnchanged(String name) throws Exception {
        Result result = run("schema", name);

        assertThat(result.exitCode()).isZero();
        assertThat(result.out()).isEqualTo(Schemas.get(name));
        assertThat(result.err()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "check", "diff", "upload", "init", "mcp", "cache", "cache update", "vex", "vex export",
            "vex import", "schema", "version"})
    void theHelpReferenceMatchesTheJvm(String command) throws Exception {
        List<String> args = new ArrayList<>(command.isEmpty() ? List.of() : List.of(command.split(" ")));
        args.addAll(List.of("--help", "--format", "json"));

        Result result = run(args.toArray(String[]::new));

        assertThat(result.exitCode()).isZero();
        assertThat(result.err()).isEmpty();
        JsonNode reference = onlyDocument(result.out(), "help");
        assertThat(reference).isEqualTo(MAPPER.readTree(cli.run(args.toArray(String[]::new)).out()));
    }

    @Test
    void checkFailsTheBuildOnTheExploitedVulnerabilityAndWritesEveryFormat() throws Exception {
        Path json = io.resolve("out/report.json");
        Path markdown = io.resolve("out/report.md");
        Path sarif = io.resolve("out/report.sarif");

        Result result = run(cli.checkArgs("check", sbom().toString(), "--output", "json=" + json,
                "--output", "markdown=" + markdown, "--output", "sarif=" + sarif));

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.out())
                .contains("[FAIL] 1 actively exploited vulnerability")
                .contains("CVE-2021-44228")
                .contains("against bsi-tr-03183-2@2.1.0");
        assertThat(result.err()).isEmpty();
        SchemaAssert.assertValid(Schemas.resource("report"), Files.readString(json));
        assertThat(Files.readString(markdown)).contains("CVE-2021-44228");
        assertThat(MAPPER.readTree(sarif.toFile()).path("version").asText()).isEqualTo("2.1.0");
    }

    @Test
    void checkInAgentModePrintsOnlyTheReportAndAgreesWithTheJvm() throws Exception {
        String[] args = cli.checkArgs("check", sbom().toString(), "--agent");
        CliHarness.Run jvm = cli.run(args);

        Result result = run(args);

        assertThat(result.exitCode()).isEqualTo(1).isEqualTo(jvm.exitCode());
        assertThat(onlyDocument(result.out(), "report").path("schema").asText()).isEqualTo(Report.SCHEMA);
        assertThat(result.err().lines()).isNotEmpty().allMatch(line -> line.startsWith("witnyx: "));
        assertThat(comparable(result.out())).isEqualTo(comparable(jvm.out()));
    }

    @Test
    void anAgentVariableFromTheBundledListSwitchesToAgentMode() throws Exception {
        Result result = run(Map.of("CLAUDECODE", "1"), "", cli.checkArgs("check", sbom().toString()));

        assertThat(result.exitCode()).isEqualTo(1);
        JsonNode caller = onlyDocument(result.out(), "report").path("caller");
        assertThat(caller.path("type").asText()).isEqualTo("agent");
        assertThat(caller.path("name").asText()).isEqualTo("claude-code");
        assertThat(caller.path("detectedBy").asText()).isEqualTo("env:CLAUDECODE");
    }

    @Test
    void anErrorInAgentModeIsTheOnlyDocumentOnStandardOutput() throws Exception {
        Path broken = Files.writeString(dir.resolve("bom.json"), "{ not json");

        Result result = run(cli.checkArgs("check", broken.toString(), "--agent"));

        assertThat(result.exitCode()).isEqualTo(2);
        assertThat(onlyDocument(result.out(), "error").path("error").path("code").asText())
                .isEqualTo("WX-SBOM-PARSE");
        assertThat(result.err()).startsWith("witnyx: error WX-SBOM-PARSE: ");
    }

    @ParameterizedTest
    @CsvSource({
            "/sboms/cyclonedx-1.6-minimal.json, cyclonedx",
            "/sboms/cyclonedx-1.6-minimal.xml, cyclonedx",
            "/sboms/spdx-2.3-github.json, spdx"})
    void readsEachFormatFromStandardInput(String fixture, String format) throws Exception {
        Path report = io.resolve("out/report.json");

        Result result = run(Map.of(), TestResources.text(fixture),
                cli.checkArgs("check", "-", "--fail-on", "none", "--output", "json=" + report));

        assertThat(result.exitCode()).as(result.err()).isZero();
        assertThat(result.err()).isEmpty();
        String document = Files.readString(report);
        SchemaAssert.assertValid(Schemas.resource("report"), document);
        JsonNode sbom = MAPPER.readTree(document).path("sbom");
        assertThat(sbom.path("format").asText()).isEqualTo(format);
        assertThat(sbom.has("path")).isFalse();
    }

    @Test
    void readsTheYamlConfig() throws Exception {
        Files.writeString(dir.resolve(".witnyx.yml"),
                "version: 1\nfailOn: [none]\nproduct:\n  name: shop-backend\n  version: \"9.9\"\n");

        Result result = run(cli.checkArgs("check", sbom().toString()));

        assertThat(result.exitCode()).isZero();
        assertThat(result.out()).contains("shop-backend 9.9").contains("[WARN] 1 actively exploited vulnerability");
    }

    @Test
    void aYamlConfigErrorNamesItsLine() throws Exception {
        Files.writeString(dir.resolve(".witnyx.yml"), "version: 1\nfailon: [none]\n");

        Result result = run(cli.checkArgs("check", sbom().toString()));

        assertThat(result.exitCode()).isEqualTo(2);
        assertThat(result.err()).contains("error WX-CONFIG").contains(".witnyx.yml:2: failon: unknown field.");
    }

    /**
     * The endoflife.date sample lists spring-core and spring-beans by package URL, not spring-web. Only the bundled
     * eol-map.json ({@code pkg:maven/org.springframework/spring-*}) ties spring-web to Spring Framework.
     */
    @Test
    void theBundledEndOfLifeMapIsUsed() throws Exception {
        Path sbom = Files.writeString(dir.resolve("bom.json"), """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "metadata": {
                    "component": { "type": "application", "bom-ref": "app", "name": "legacy-app", "version": "1.0.0" }
                  },
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "spring-web",
                      "name": "spring-web",
                      "version": "6.0.23",
                      "purl": "pkg:maven/org.springframework/spring-web@6.0.23"
                    }
                  ],
                  "dependencies": [
                    { "ref": "app", "dependsOn": ["spring-web"] },
                    { "ref": "spring-web", "dependsOn": [] }
                  ]
                }
                """);

        Result result = run(cli.checkArgs("check", sbom.toString(), "--fail-on", "eol"));

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.out())
                .contains("[FAIL] 1 component past end of life")
                .contains("Spring Framework 6.0 reached end of life on 2024-06-30");
    }

    @Test
    void diffInAgentModePrintsOnlyTheDiffAndAgreesWithTheJvm() throws Exception {
        Path oldSbom = TestResources.copyTo("/sboms/bsi-complete-1.6.json", dir, "old-bom.json");
        Path oldReport = Files.writeString(dir.resolve("old-report.json"),
                new JsonReportWriter().write(SampleReports.passing()));
        Path newReport = Files.writeString(dir.resolve("witnyx-report.json"),
                new JsonReportWriter().write(SampleReports.failing()));
        String[] args = {"diff", "--agent", "--old", oldSbom.toString(), "--old", oldReport.toString(),
                "--new", sbom().toString(), "--new", newReport.toString()};
        CliHarness.Run jvm = cli.run(args);

        Result result = run(args);

        assertThat(result.exitCode()).isZero().isEqualTo(jvm.exitCode());
        JsonNode diff = onlyDocument(result.out(), "diff");
        assertThat(diff.path("schema").asText()).isEqualTo(Diff.SCHEMA);
        assertThat(diff.path("quality").path("basis").asText()).isEqualTo("sbom");
        assertThat(result.err().lines()).isNotEmpty().allMatch(line -> line.startsWith("witnyx: "));
        assertThat(diff).isEqualTo(MAPPER.readTree(jvm.out()));
    }

    @Test
    void diffWritesMarkdownForAPerson() throws Exception {
        Path markdown = io.resolve("out/diff.md");

        Result result = run("diff", TestResources.copyTo("/sboms/bsi-complete-1.6.json", dir, "old-bom.json")
                .toString(), sbom().toString(), "--output", "markdown=" + markdown);

        assertThat(result.exitCode()).isZero();
        assertThat(result.out()).startsWith("Witnyx diff").contains("\nComponents: ");
        assertThat(result.err()).isEmpty();
        assertThat(Files.readString(markdown)).startsWith("## Witnyx diff");
    }

    @Test
    void initInAgentModePrintsThePlanAndWritesNothing() throws Exception {
        Path repo = Files.createDirectory(dir.resolve("repo"));

        Result result = run("init", "--agent", "--repo-dir", repo.toString());

        assertThat(result.exitCode()).isZero();
        JsonNode plan = onlyDocument(result.out(), "init");
        assertThat(plan.path("files").findValuesAsText("status")).containsExactly("planned", "planned", "planned");
        try (Stream<Path> files = Files.list(repo)) {
            assertThat(files).isEmpty();
        }
        assertThat(result.err().lines())
                .containsExactly("witnyx: nothing was written; without --write init only prints its plan");
    }

    @Test
    void initWritesTheBundledTemplates() throws Exception {
        Path repo = Files.createDirectory(dir.resolve("repo"));

        Result result = run("init", "--repo-dir", repo.toString());

        assertThat(result.exitCode()).isZero();
        assertThat(repo.resolve(".witnyx.yml")).hasContent(InitCommand.template("witnyx.yml"));
        assertThat(repo.resolve("SECURITY.md")).hasContent(InitCommand.template("SECURITY.md"));
        assertThat(repo.resolve(".github/workflows/release-security-check.yml"))
                .hasContent(InitCommand.template("release-security-check.yml"));
    }

    /**
     * Plan X3: export and import in agent mode, each compared with the JVM, so that a Jackson type or a command
     * constructor that the native-image metadata lacks shows up as a difference.
     */
    @Test
    void vexExportAndImportAgreeWithTheJvm() throws Exception {
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        Path repo = Files.createDirectory(dir.resolve("repo"));
        TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", repo, "bom.json");
        Files.writeString(repo.resolve(".witnyx.yml"), """
                version: 1
                notAffected:
                  - id: CVE-2021-44228
                    component: pkg:maven/org.apache.logging.log4j/log4j-core
                    justification: vulnerable_code_not_in_execute_path
                    note: JNDI lookups are disabled
                    assessedBy: Security team
                    approvedBy: Jane Doe <jane@example.com>
                    approvedOn: %s
                    expires: %s
                """.formatted(today.minusDays(1), today.plusDays(30)));
        Path nativeFile = io.resolve("native.openvex.json");
        Path jvmFile = io.resolve("jvm.openvex.json");

        Result export = run("vex", "export", "--agent", "--repo-dir", repo.toString(), "--author", "Example Corp",
                "--output", nativeFile.toString());
        CliHarness.Run jvmExport = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")), "vex", "export",
                "--repo-dir", repo.toString(), "--author", "Example Corp", "--output", jvmFile.toString());

        assertThat(export.exitCode()).as(export.err()).isZero();
        assertThat(export.err()).isEmpty();
        ObjectNode summary = (ObjectNode) onlyDocument(export.out(), "vex");
        assertThat(summary.remove("file").asText()).isEqualTo(nativeFile.toString());
        ObjectNode jvmSummary = (ObjectNode) MAPPER.readTree(jvmExport.out());
        jvmSummary.remove("file");
        jvmSummary.set("nextActions", summary.get("nextActions")); // they name the file
        assertThat(summary).isEqualTo(jvmSummary);
        ObjectNode document = (ObjectNode) MAPPER.readTree(nativeFile.toFile());
        ObjectNode jvmDocument = (ObjectNode) MAPPER.readTree(jvmFile.toFile());
        document.remove("timestamp");
        jvmDocument.remove("timestamp");
        assertThat(document).isEqualTo(jvmDocument);
        SchemaAssert.assertValid("/openvex/openvex_json_schema_0.2.0.json", Files.readString(nativeFile));

        Path imported = Files.createDirectory(dir.resolve("imported"));
        TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", imported, "bom.json");
        Result preview = run("vex", "import", nativeFile.toString(), "--agent", "--repo-dir", imported.toString());
        CliHarness.Run jvmPreview = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")), "vex", "import",
                nativeFile.toString(), "--repo-dir", imported.toString());

        assertThat(preview.exitCode()).as(preview.err()).isZero();
        assertThat(onlyDocument(preview.out(), "vex")).isEqualTo(MAPPER.readTree(jvmPreview.out()));
        assertThat(imported.resolve(".witnyx.yml")).doesNotExist();

        Result write = run("vex", "import", nativeFile.toString(), "--write", "--repo-dir", imported.toString());

        assertThat(write.exitCode()).as(write.err()).isZero();
        List<NotAffectedEntry> entries = new ConfigLoader().load(imported.resolve(".witnyx.yml")).notAffected();
        assertThat(entries).singleElement().satisfies(entry -> {
            assertThat(entry.component().canonical())
                    .isEqualTo("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
            assertThat(entry.assessedBy()).isEqualTo("Example Corp (OpenVEX)");
            assertThat(entry.approved()).isFalse();
        });
    }

    @Test
    void cacheUpdateStoresTheThreeFeedsAndVersionShowsTheirAge() throws Exception {
        Result update = run(cli.cacheArgs("cache", "update"));

        assertThat(update.exitCode()).isZero();
        assertThat(update.out().lines()).containsExactly(
                "Cache folder: " + cli.cacheDir(),
                "cisa-kev: updated, 2 vulnerabilities",
                "enisa-euvd: updated, 1000 vulnerabilities",
                "endoflife-date: updated, 3 products",
                "osv: not cached; OSV is queried live, so a check with --offline is incomplete and --offline "
                        + "--strict never exits 0.");
        assertThat(update.err()).isEmpty();

        Result version = run("version", "--cache-dir", cli.cacheDir().toString());

        assertThat(version.exitCode()).isZero();
        assertThat(version.out().lines().skip(2)).containsExactly(
                "cisa-kev: less than an hour old",
                "enisa-euvd: less than an hour old",
                "endoflife-date: less than an hour old");
    }

    /** {@code upload --agent} of {@code sbom} to {@code service} for production, with CliHarness's cache, then more. */
    private String[] uploadArgs(StubHttpServer service, Path sbom, String... more) {
        List<String> args = new ArrayList<>(List.of("--api-url", service.baseUri().toString()));
        args.addAll(List.of(more));
        return uploadArgsWithoutAnAddress(sbom, args.toArray(String[]::new));
    }

    /** {@link #uploadArgs} without an address: the caller gives one in {@code more}, or in WITNYX_API_URL, or none. */
    private String[] uploadArgsWithoutAnAddress(Path sbom, String... more) {
        List<String> args = new ArrayList<>(List.of("upload", "--agent", "--sbom", sbom.toString(), "--env",
                "production", "--cache-dir", cli.cacheDir().toString()));
        args.addAll(List.of(more));
        return args.toArray(String[]::new);
    }

    /** The upload contract's 201 answer for an SBOM with this SHA-256, and for a report when one was sent. */
    private static String receipt(String sbomSha256, String reportSha256, int gapsRecorded) {
        return """
                {
                  "uploadVersion": 1,
                  "deploy": "%s",
                  "service": "%s",
                  "receivedAt": "2026-11-18T10:00:01.234Z",
                  "evidence": {"seq": 42, "hash": "%s"},
                  "sbom": {"sha256": "%s", "format": "cyclonedx", "components": 3, "componentsWithPurl": 3},
                  "report": %s,
                  "gapsRecorded": %d
                }""".formatted(DEPLOY, SERVICE, "a1".repeat(32), sbomSha256,
                reportSha256 == null ? "null" : "{\"sha256\": \"" + reportSha256 + "\"}", gapsRecorded);
    }

    private static String sha256(Path file) throws IOException, NoSuchAlgorithmException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
    }

    /** The parts of a recorded multipart request, by name, as text: what the service reads. */
    private static Map<String, String> parts(StubHttpServer.Recorded request) {
        String type = request.headers().get("Content-type").getFirst();
        String delimiter = "--" + type.substring(type.indexOf("boundary=") + "boundary=".length());
        Map<String, String> parts = new LinkedHashMap<>();
        for (String piece : request.body().split(Pattern.quote(delimiter))) {
            int head = piece.indexOf("\r\n\r\n");
            Matcher name = Pattern.compile("name=\"([a-z]+)\"").matcher(piece);
            if (head > 0 && name.find() && name.start() < head) {
                parts.put(name.group(1), piece.substring(head + 4, piece.length() - 2));
            }
        }
        return parts;
    }

    /**
     * Plan U ruling 16: an upload in agent mode, to a loopback stub that answers as the service does. check writes the
     * report first, so the request carries the three parts of the upload contract. The JVM's document for the same
     * upload is the reference.
     */
    @Test
    void uploadInAgentModeSendsTheThreePartsWithTheKeyAndAgreesWithTheJvm() throws Exception {
        Path sbom = sbom();
        Path report = io.resolve("out/report.json");
        assertThat(run(cli.checkArgs("check", sbom.toString(), "--output", "json=" + report)).exitCode()).isEqualTo(1);
        try (StubHttpServer service = StubHttpServer.start()) {
            service.on("POST", DEPLOYS, 201, receipt(sha256(sbom), sha256(report), 0));
            String[] args = uploadArgs(service, sbom, "--report", report.toString(), "--commit", COMMIT);

            Result result = run(Map.of("WITNYX_API_KEY", KEY), "", args);
            CliHarness.Run jvm = cli.run(CliHarness.env(Map.of("WITNYX_API_KEY", KEY)), args);

            assertThat(result.exitCode()).isZero().isEqualTo(jvm.exitCode());
            JsonNode document = onlyDocument(result.out(), "upload");
            assertThat(document.path("status").asText()).isEqualTo("uploaded");
            assertThat(document.path("exitCode").asInt()).isZero();
            assertThat(document.path("receipt").path("deploy").asText()).isEqualTo(DEPLOY);
            assertThat(document.path("report").path("path").asText()).isEqualTo(report.toString());
            assertThat(document.path("notes")).isEmpty();
            assertThat(document).isEqualTo(MAPPER.readTree(jvm.out()));
            assertThat(result.err().lines()).containsExactly(
                    "witnyx: uploading " + sbom + " (3 components) to 127.0.0.1:" + service.baseUri().getPort(),
                    "witnyx: done: uploaded, exit code 0");
            StubHttpServer.Recorded request = service.requests().getFirst();
            assertThat(request.method()).isEqualTo("POST");
            assertThat(request.path()).isEqualTo(DEPLOYS);
            assertThat(request.headers().get("Authorization")).containsExactly("Bearer " + KEY);
            Map<String, String> parts = parts(request);
            assertThat(parts.keySet()).containsExactly("metadata", "sbom", "report");
            assertThat(parts.get("sbom")).isEqualTo(Files.readString(sbom));
            assertThat(parts.get("report")).isEqualTo(Files.readString(report));
            JsonNode metadata = MAPPER.readTree(parts.get("metadata"));
            assertThat(metadata.path("environment").asText()).isEqualTo("production");
            assertThat(metadata.path("commit").asText()).isEqualTo(COMMIT);
            assertThat(metadata.path("client").path("version").asText()).isEqualTo(WitnyxVersion.get());
            assertThat(result.out() + result.err()).doesNotContain(KEY);
        }
    }

    /**
     * An upload the service does not record is remembered in the cache folder, without the key, and goes with the next
     * upload that succeeds: the gap store's files, lock and JSON work in the binary too.
     */
    @Test
    void aFailedUploadIsRememberedAndReportedWithTheNextOneThatSucceeds() throws Exception {
        Path sbom = sbom();
        try (StubHttpServer service = StubHttpServer.start()) {
            service.on("POST", DEPLOYS, 503, "{\"error\":{\"code\":\"unavailable\",\"message\":\"down\"}}");
            service.on("POST", DEPLOYS, 201, receipt(sha256(sbom), null, 1));
            String[] args = uploadArgsWithoutAnAddress(sbom);
            Map<String, String> variables = Map.of("WITNYX_API_KEY", KEY, "WITNYX_API_URL",
                    service.baseUri().toString());

            Result failed = run(variables, "", args);
            Result recorded = run(variables, "", args);

            assertThat(failed.exitCode()).isZero();
            JsonNode notUploaded = onlyDocument(failed.out(), "upload");
            assertThat(notUploaded.path("status").asText()).isEqualTo("not_uploaded");
            assertThat(notUploaded.path("failure").path("reason").asText()).isEqualTo("http_status");
            assertThat(notUploaded.path("failure").path("code").asText()).isEqualTo("WX-UPLOAD");
            assertThat(notUploaded.path("failureRemembered").asBoolean()).isTrue();
            assertThat(notUploaded.path("gapsPending").asInt()).isEqualTo(1);
            assertThat(recorded.exitCode()).isZero();
            JsonNode uploaded = onlyDocument(recorded.out(), "upload");
            assertThat(uploaded.path("status").asText()).isEqualTo("uploaded");
            assertThat(uploaded.path("gapsSent").asInt()).isEqualTo(1);
            assertThat(uploaded.path("gapsPending").asInt()).isZero();
            assertThat(uploaded.path("notes")).isEmpty();
            assertThat(service.requests()).hasSize(2);
            JsonNode gaps = MAPPER.readTree(parts(service.requests().getLast()).get("metadata")).path("gaps");
            assertThat(gaps).hasSize(1);
            assertThat(gaps.get(0).path("reason").asText()).isEqualTo("http_status");
            Path uploads = cli.cacheDir().resolve("uploads");
            assertThat(MAPPER.readTree(uploads.resolve("gaps-" + GapStore.id(KEY) + ".json").toFile()))
                    .isEqualTo(MAPPER.readTree("{\"v\":1,\"service\":\"" + SERVICE + "\",\"gaps\":[]}"));
            try (Stream<Path> files = Files.walk(cli.cacheDir())) {
                for (Path file : files.toList()) {
                    assertThat(file.toString()).doesNotContain(KEY);
                    if (Files.isRegularFile(file)) {
                        assertThat(Files.readString(file, StandardCharsets.ISO_8859_1)).doesNotContain(KEY);
                    }
                }
            }
            assertThat(failed.out() + failed.err() + recorded.out() + recorded.err()).doesNotContain(KEY);
        }
    }

    /** Without an address nothing is sent, and the binary's document is the JVM's. */
    @Test
    void withoutAServerTheBinarySendsNothingAndAgreesWithTheJvm() throws Exception {
        Path sbom = sbom();
        try (StubHttpServer service = StubHttpServer.start()) {
            String[] args = uploadArgsWithoutAnAddress(sbom);

            Result result = run(Map.of("WITNYX_API_KEY", KEY), "", args);
            CliHarness.Run jvm = cli.run(CliHarness.env(Map.of("WITNYX_API_KEY", KEY)), args);

            assertThat(result.exitCode()).isZero().isEqualTo(jvm.exitCode());
            JsonNode document = onlyDocument(result.out(), "upload");
            assertThat(document.path("status").asText()).isEqualTo("not_uploaded");
            assertThat(document.path("failure").path("reason").asText()).isEqualTo("no_server");
            assertThat(document).isEqualTo(MAPPER.readTree(jvm.out()));
            assertThat(service.requests()).isEmpty();
            assertThat(result.out() + result.err()).doesNotContain(KEY);
        }
    }

    /**
     * Spike S4 (Plan 5 ruling 5): the binary serves MCP on standard input and output. Like a client, the test waits
     * for each answer before it sends the next request, and closes standard input only at the end: the SDK drops
     * answers still pending when standard input closes. The JVM's answers are the reference, so a record that lost
     * its reflection entry shows up as a difference. The client also changes its roots: the server asks for
     * roots/list, and the session must go on after the answer, whose records the agent never saw before the Plan 5
     * fix wave.
     */
    @Test
    void mcpServesInitializeToolsListAndGetReportSchema() throws Exception {
        JsonNode jvmInitialized;
        JsonNode jvmTools;
        try (McpTestClient jvm = McpTestClient.start(new McpContext(dir.toRealPath(), cli.cacheDir(),
                Duration.ofSeconds(120), FeedUrls.defaults(), Clock.systemUTC(), new ReportCache()))) {
            jvmInitialized = jvm.initialize("native-smoke-test");
            jvmTools = jvm.listTools();
        }
        Path err = Files.createTempFile(io, "stderr", ".txt");
        ProcessBuilder builder = new ProcessBuilder(binary.toString(), "mcp", "--repo-dir", dir.toString(),
                "--cache-dir", cli.cacheDir().toString()).directory(dir.toFile()).redirectError(err.toFile());
        builder.environment().keySet().removeIf(name -> !KEPT_VARIABLES.contains(name.toUpperCase(Locale.ROOT)));
        Process process = builder.start();
        McpTestClient client = McpTestClient.connect(process.getOutputStream(), process.getInputStream(),
                process::destroyForcibly);
        List<JsonNode> rootsAsked = new ArrayList<>();
        client.onRequest("roots/list", params -> {
            rootsAsked.add(params);
            return Map.of("roots", List.of(Map.of("uri", dir.toUri().toString(), "name", "repository")));
        });
        try {
            JsonNode initialized;
            try {
                initialized = client.initialize("native-smoke-test");
            } catch (AssertionError e) {
                throw new AssertionError("The native binary did not answer initialize. The likely cause is missing "
                        + "reachability metadata for the SDK's McpSchema records (Plan 5, Task 2, Step 18); a "
                        + "missing constructor shows as MissingReflectionRegistrationError on standard error, and "
                        + "slf4j-nop drops the SDK's own logging. Standard error: " + text(err), e);
            }
            client.notify("notifications/roots/list_changed");
            JsonNode tools;
            JsonNode logging;
            try {
                tools = client.listTools(); // the client answers roots/list while it waits
                logging = client.request("logging/setLevel", Map.of("level", "info"));
            } catch (AssertionError e) {
                throw new AssertionError("The session ended after the answer to roots/list. The likely cause is "
                        + "missing reachability metadata for McpSchema$ListRootsResult or $Root (the Plan 5 fix "
                        + "wave). Standard error: " + text(err), e);
            }
            JsonNode report = client.call("get_report_schema", Map.of());
            JsonNode unknown = client.call("get_report_schema", Map.of("name", "nope"));

            process.getOutputStream().close();

            assertThat(process.waitFor(PROCESS_SECONDS, TimeUnit.SECONDS)).as("mcp exits when its input closes")
                    .isTrue();
            assertThat(process.exitValue()).isZero();
            assertThat(client.awaitEndOfOutput(Duration.ofSeconds(10))).isTrue();
            assertThat(text(err)).isEmpty();
            assertThat(initialized).isEqualTo(jvmInitialized);
            assertThat(initialized.path("serverInfo").path("version").asText()).isEqualTo(WitnyxVersion.get());
            assertThat(tools).isEqualTo(jvmTools);
            assertThat(report.path("isError").asBoolean()).isFalse();
            assertThat(report.path("content").get(0).path("text").asText()).isEqualTo(Schemas.get("report"));
            assertThat(unknown.path("isError").asBoolean()).isTrue();
            JsonNode error = McpTestClient.document(unknown);
            SchemaAssert.assertValid(Schemas.resource("error"), error.toString());
            assertThat(error.path("error").path("code").asText()).isEqualTo("WX-CONFIG");
            assertThat(logging.has("error")).as(logging.toString()).isFalse();
            assertThat(rootsAsked).hasSize(1);
            assertThat(client.lines()).hasSize(6); // five answers and the server's roots/list request
            for (String line : client.lines()) {
                assertThat(line.chars()).as(line).allMatch(c -> c >= 0x20 && c < 0x7F);
                assertThat(MAPPER.readTree(line).path("jsonrpc").asText()).as(line).isEqualTo("2.0");
            }
        } finally {
            client.close();
        }
    }

    /** The feeds of {@link #cli}'s stub, for an MCP server in this JVM. */
    private FeedUrls stubFeeds() {
        return FeedUrls.of(cli.server().baseUri(), cli.server().baseUri().resolve("/kev.json"),
                cli.server().baseUri().resolve("/euvd.json"), cli.server().baseUri().resolve("/eol.json"));
    }

    /** The one text content item of a tool result, as written: the JSON document the tool returned. */
    private static String resultText(JsonNode result) {
        assertThat(result.path("content")).hasSize(1);
        return result.path("content").get(0).path("text").asText();
    }

    @Test
    void mcpCheckSbomReturnsOneAsciiReportWithTheAgentNotesAndAgreesWithTheJvm() throws Exception {
        Path sbom = sbom();
        String jvmReport;
        McpContext context = new McpContext(dir.toRealPath(), cli.cacheDir(), Duration.ofSeconds(60), stubFeeds(),
                Clock.systemUTC(), new ReportCache());
        try (McpTestClient jvm = McpTestClient.start(context)) {
            jvm.initialize("native-smoke");
            jvmReport = resultText(jvm.call("check_sbom", Map.of("sbom", sbom.toString())));
        }

        String nativeReport;
        JsonNode explanation;
        try (NativeMcpSession mcp = new NativeMcpSession()) {
            mcp.initialize("native-smoke");
            JsonNode result = mcp.call("check_sbom", Map.of("sbom", sbom.toString()));
            assertThat(result.path("isError").asBoolean()).isFalse();
            nativeReport = resultText(result);
            JsonNode explained = mcp.call("explain_finding", Map.of("id", "CVE-2021-44228", "sbom", sbom.toString()));
            assertThat(explained.path("isError").asBoolean()).as(explained.toString()).isFalse();
            explanation = MAPPER.readTree(resultText(explained));
        }

        JsonNode report = onlyDocument(nativeReport, "report");
        assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
        assertThat(report.path("caller").path("type").asText()).isEqualTo("agent");
        assertThat(report.path("caller").path("name").asText()).isEqualTo("native-smoke");
        assertThat(report.path("caller").path("detectedBy").asText()).isEqualTo("mcp");
        List<String> notes = new ArrayList<>();
        report.path("agentNotes").forEach(note -> notes.add(note.asText()));
        assertThat(notes).isEqualTo(AgentNotes.STANDARD);
        assertThat(report.path("regulatoryNote").path("text").asText()).isEqualTo(RegulatoryNote.TEXT);
        assertThat(comparable(nativeReport)).isEqualTo(comparable(jvmReport));
        assertThat(explanation.path("id").asText()).isEqualTo("CVE-2021-44228");
        assertThat(explanation.path("findings")).isNotEmpty();
        for (JsonNode item : explanation.path("findings")) {
            assertThat(item.path("finding").path("id").asText()).isEqualToIgnoringCase("CVE-2021-44228");
            assertThat(report.path("findings")).contains(item.path("finding"));
            assertThat(item.path("explanation").asText()).isNotBlank();
            assertThat(item.path("fix")).isEqualTo(item.path("finding").path("fix"));
        }
        assertThat(explanation.path("regulatoryNote").path("text").asText()).isEqualTo(RegulatoryNote.TEXT);
        assertThat(explanation.path("agentNotes")).isEqualTo(report.path("agentNotes"));
    }

    @Test
    void mcpProposeNotAffectedWritesAPendingEntryThatStillFailsTheCheck() throws Exception {
        Path repo = Files.createDirectory(dir.resolve("repo"));
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", repo, "bom.json");
        LocalDate expires = LocalDate.now(ZoneOffset.UTC).plusMonths(6);
        Map<String, Object> arguments = new HashMap<>(Map.of(
                "id", "CVE-2021-44228",
                "component", "pkg:maven/org.apache.logging.log4j/log4j-core",
                "justification", "vulnerable_code_not_in_execute_path",
                "assessedBy", "native-smoke (agent)",
                "expires", expires.toString(),
                "repoDir", repo.toString()));

        try (NativeMcpSession mcp = new NativeMcpSession()) {
            mcp.initialize("native-smoke");

            Map<String, Object> approving = new HashMap<>(arguments);
            approving.put("approvedBy", "Jane Doe <jane@example.com>");
            JsonNode refused = mcp.call("propose_not_affected", approving);
            assertThat(refused.path("isError").asBoolean()).isTrue();
            assertThat(onlyDocument(resultText(refused), "error").path("error").path("code").asText())
                    .isEqualTo("WX-CONFIG");
            assertThat(repo.resolve(".witnyx.yml")).doesNotExist();

            JsonNode proposed = mcp.call("propose_not_affected", arguments);
            assertThat(proposed.path("isError").asBoolean()).isFalse();
            JsonNode proposal = MAPPER.readTree(resultText(proposed));
            assertThat(proposal.path("written").asBoolean()).isTrue();
            assertThat(proposal.path("file").asText())
                    .isEqualTo(repo.toRealPath().resolve(".witnyx.yml").toString());
            assertThat(proposal.path("diff").asText()).startsWith("--- /dev/null\n+++ b/.witnyx.yml\n");
            assertThat(new ConfigLoader().loadFromRepository(repo).notAffected()).containsExactly(
                    new NotAffectedEntry("CVE-2021-44228",
                            Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core"),
                            "vulnerable_code_not_in_execute_path", null, "native-smoke (agent)", null, null, expires));

            JsonNode checked = mcp.call("check_sbom", Map.of("sbom", sbom.toString(), "repoDir", repo.toString()));
            JsonNode report = onlyDocument(resultText(checked), "report");
            assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
            assertThat(report.path("findings").findValuesAsText("status")).contains("pending_review");
        }
    }

    /**
     * {@code witnyx mcp} as a process (Plan 5 ruling 5), with the stub's feeds, the test's cache and
     * {@link #dir} as its folder, spoken to through {@link McpTestClient#connect}. Standard error goes to a file, and
     * a missing answer reports it.
     */
    private final class NativeMcpSession implements AutoCloseable {

        private final Process process;
        private final McpTestClient client;
        private final Path stderr;

        NativeMcpSession() throws IOException {
            List<String> command = new ArrayList<>();
            command.add(binary.toString());
            command.addAll(List.of(cli.checkArgs("mcp")));
            stderr = Files.createTempFile(io, "mcp-stderr", ".txt");
            ProcessBuilder builder = new ProcessBuilder(command).directory(dir.toFile())
                    .redirectError(stderr.toFile());
            builder.environment().keySet().removeIf(name -> !KEPT_VARIABLES.contains(name.toUpperCase(Locale.ROOT)));
            process = builder.start();
            client = McpTestClient.connect(process.getOutputStream(), process.getInputStream(), () -> {
            });
        }

        void initialize(String clientName) throws IOException {
            try {
                client.initialize(clientName);
            } catch (AssertionError e) {
                throw new AssertionError("witnyx mcp did not answer initialize; standard error: "
                        + Files.readString(stderr), e);
            }
        }

        /** tools/call: the result, after checking that every line on standard output so far is ASCII. */
        JsonNode call(String tool, Map<String, Object> arguments) throws IOException {
            JsonNode result;
            try {
                result = client.call(tool, arguments);
            } catch (AssertionError e) {
                throw new AssertionError("witnyx mcp did not answer " + tool + "; standard error: "
                        + Files.readString(stderr), e);
            }
            for (String line : client.lines()) {
                assertThat(line.chars()).as("ASCII on standard output: " + line).allMatch(c -> c < 0x80);
            }
            return result;
        }

        /** Closes standard input, as a client does at the end; the server must then exit 0 on its own. */
        @Override
        public void close() throws IOException, InterruptedException {
            process.getOutputStream().close();
            try {
                if (!process.waitFor(PROCESS_SECONDS, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    throw new AssertionError("witnyx mcp did not exit within " + PROCESS_SECONDS
                            + " seconds after its standard input closed");
                }
                assertThat(process.exitValue()).as("exit code; standard error: " + Files.readString(stderr)).isZero();
                assertThat(Files.readString(stderr)).doesNotContain("SLF4J");
            } finally {
                client.close();
            }
        }
    }
}
