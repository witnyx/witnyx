package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** {@code witnyx vex export} and {@code witnyx vex import} (Plan X3, tasks 5 and 6). */
class VexCommandTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Environment AGENT = CliHarness.env(Map.of("CLAUDECODE", "1"));
    private static final String OPENVEX_SCHEMA = "/openvex/openvex_json_schema_0.2.0.json";
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core";
    private static final String LOG4J_SHIPPED = LOG4J + "@2.14.1";
    private static final String ANGULAR = "pkg:npm/%40angular/core";
    private static final String PRODUCT = "pkg:maven/com.example/my-app@2.4.1";
    private static final LocalDate TODAY = LocalDate.now(ZoneOffset.UTC);

    @TempDir
    Path dir;

    private CliHarness cli;
    private Path repo;

    @BeforeEach
    void setUp() throws IOException {
        cli = new CliHarness(dir);
        repo = Files.createDirectory(dir.resolve("repo"));
        Files.writeString(repo.resolve("bom.json"), TestResources.text("/sboms/cyclonedx-1.6-minimal.json"));
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    private String[] vex(String command, String... flags) {
        return Stream.concat(Stream.of("vex", command, "--repo-dir", repo.toString()), Stream.of(flags))
                .toArray(String[]::new);
    }

    /** An approved entry for Log4Shell in log4j-core, any version, and a pending one for Angular. */
    private void writeConfig() throws IOException {
        Files.writeString(repo.resolve(".witnyx.yml"), """
                # Assessments of this product
                version: 1
                notAffected:
                  - id: CVE-2021-44228
                    component: %s
                    justification: vulnerable_code_not_in_execute_path
                    note: JNDI lookups are disabled in our configuration
                    assessedBy: Security team
                    approvedBy: Jane Doe <jane@example.com>
                    approvedOn: %s
                    expires: %s
                  - id: CVE-2024-0001
                    component: %s
                    justification: vulnerable_code_not_present
                    assessedBy: Claude
                    approvedBy:
                    approvedOn:
                    expires: %s
                """.formatted(LOG4J, TODAY.minusDays(10), TODAY.plusDays(100), ANGULAR, TODAY.plusDays(100)));
    }

    private Path openVex() throws IOException {
        return Files.writeString(dir.resolve("acme.openvex.json"), """
                {
                  "@context": "https://openvex.dev/ns/v0.2.0",
                  "@id": "https://acme.example/vex/2026-001",
                  "author": "Acme PSIRT",
                  "timestamp": "2026-11-01T10:00:00Z",
                  "version": 1,
                  "statements": [
                    {
                      "vulnerability": {"name": "CVE-2021-45046"},
                      "products": [{
                        "@id": "pkg:maven/com.acme/widget@3.0.0",
                        "subcomponents": [{"@id": "%s"}]
                      }],
                      "status": "not_affected",
                      "justification": "vulnerable_code_not_in_execute_path",
                      "impact_statement": "Widget never passes user input to a logger."
                    },
                    {
                      "vulnerability": {"name": "CVE-2024-0001"},
                      "products": [{"@id": "pkg:npm/%%40angular/core@17.0.0"}],
                      "status": "affected"
                    }
                  ]
                }
                """.formatted(LOG4J_SHIPPED));
    }

    private static List<String> texts(JsonNode array) {
        List<String> texts = new ArrayList<>();
        array.forEach(node -> texts.add(node.asText()));
        return texts;
    }

    /** Creates a symbolic link, or skips the test where the file system cannot (as InitCommandTest does). */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    // export

    @Test
    void exportWritesTheApprovedEntriesThatApplyAsAnOpenVexDocument() throws IOException {
        writeConfig();
        Path output = dir.resolve("out/vex.openvex.json");

        CliHarness.Run run = cli.run(vex("export", "--author", "Example Corp PSIRT", "--output", output.toString()));

        assertThat(run.exitCode()).as(run.err()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "exported CVE-2021-44228 for " + LOG4J_SHIPPED + ": vulnerable_code_not_in_execute_path",
                "left out CVE-2024-0001 for " + ANGULAR + ": pending human review: approvedBy is empty",
                "wrote " + output + ": 1 statement about " + PRODUCT,
                "next: Publish " + output + " with the release",
                "next: Have a person review the pending entries in .witnyx.yml; approved entries are exported "
                        + "the next time");
        assertThat(run.err()).isEmpty();
        String json = Files.readString(output);
        SchemaAssert.assertValid(OPENVEX_SCHEMA, json);
        JsonNode document = MAPPER.readTree(json);
        assertThat(document.path("author").asText()).isEqualTo("Example Corp PSIRT");
        assertThat(document.path("tooling").asText()).startsWith("witnyx ");
        JsonNode statement = document.path("statements").path(0);
        assertThat(document.path("statements")).hasSize(1);
        assertThat(statement.path("vulnerability").path("name").asText()).isEqualTo("CVE-2021-44228");
        assertThat(statement.path("products").path(0).path("@id").asText()).isEqualTo(PRODUCT);
        assertThat(statement.path("products").path(0).path("subcomponents").path(0).path("@id").asText())
                .isEqualTo(LOG4J_SHIPPED);
        assertThat(statement.path("impact_statement").asText())
                .isEqualTo("JNDI lookups are disabled in our configuration");
        assertThat(json).doesNotContain("Jane").doesNotContain("jane@example.com").doesNotContain("Security team");
    }

    @Test
    void exportInAgentModePrintsTheSummaryAsAVexDocument() throws IOException {
        writeConfig();
        Path output = dir.resolve("vex.openvex.json");

        CliHarness.Run run = cli.run(AGENT, vex("export", "--author", "Example Corp PSIRT", "--output",
                output.toString()));

        assertThat(run.exitCode()).as(run.err()).isZero();
        SchemaAssert.assertValid(Schemas.resource("vex"), run.out());
        JsonNode summary = MAPPER.readTree(run.out());
        assertThat(summary.path("schema").asText()).isEqualTo("https://witnyx.dev/schemas/vex/v1.json");
        assertThat(summary.path("command").asText()).isEqualTo("export");
        assertThat(summary.path("file").asText()).isEqualTo(output.toString());
        assertThat(summary.path("written").asBoolean()).isTrue();
        String id = MAPPER.readTree(Files.readString(output)).path("@id").asText();
        assertThat(summary.path("document").path("id").asText()).isEqualTo(id).startsWith("urn:uuid:");
        assertThat(summary.path("document").path("product").asText()).isEqualTo(PRODUCT);
        assertThat(texts(summary.path("statements").path(0).path("components"))).containsExactly(LOG4J_SHIPPED);
        assertThat(summary.path("skipped").path(0).path("reason").asText())
                .isEqualTo("pending human review: approvedBy is empty");
        assertThat(run.err()).isEmpty();
    }

    @Test
    void exportWritesNothingWhenNoApprovedEntryAppliesAndStillExitsZero() throws IOException {
        Files.writeString(repo.resolve(".witnyx.yml"), """
                version: 1
                notAffected:
                  - id: CVE-2024-0001
                    component: %s
                    justification: vulnerable_code_not_present
                    assessedBy: Claude
                    approvedBy:
                    approvedOn:
                    expires: %s
                """.formatted(ANGULAR, TODAY.plusDays(100)));
        Path output = dir.resolve("vex.openvex.json");

        CliHarness.Run run = cli.run(vex("export", "--author", "Example Corp", "--output", output.toString()));
        CliHarness.Run agent = cli.run(AGENT, vex("export", "--author", "Example Corp", "--output",
                output.toString()));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "left out CVE-2024-0001 for " + ANGULAR + ": pending human review: approvedBy is empty",
                "nothing written: no approved entry applies to the SBOM, and an OpenVEX document needs at least "
                        + "one statement",
                "next: Have a person review the pending entries in .witnyx.yml; approved entries are exported "
                        + "the next time");
        assertThat(output).doesNotExist();
        assertThat(agent.exitCode()).isZero();
        SchemaAssert.assertValid(Schemas.resource("vex"), agent.out());
        JsonNode summary = MAPPER.readTree(agent.out());
        assertThat(summary.path("written").asBoolean()).isFalse();
        assertThat(summary.has("document")).isFalse();
        assertThat(summary.path("statements")).isEmpty();
        assertThat(agent.err()).isEqualTo("witnyx: nothing was written; no approved entry applies to the SBOM"
                + System.lineSeparator());
    }

    @Test
    void exportWithoutAConfigWritesNothing() {
        Path output = dir.resolve("vex.openvex.json");

        CliHarness.Run run = cli.run(vex("export", "--author", "Example Corp", "--output", output.toString()));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "nothing written: no approved entry applies to the SBOM, and an OpenVEX document needs at least "
                        + "one statement");
        assertThat(output).doesNotExist();
    }

    @Test
    void exportReadsTheConfigAndTheSbomNamedByTheirOptions() throws IOException {
        writeConfig();
        Path config = Files.move(repo.resolve(".witnyx.yml"), dir.resolve("assessments.yml"));
        Path sbom = Files.move(repo.resolve("bom.json"), dir.resolve("app.cdx.json"));
        Path output = dir.resolve("vex.openvex.json");

        CliHarness.Run run = cli.run(vex("export", "--author", "Example Corp", "--output", output.toString(),
                "--config", config.toString(), "--sbom", sbom.toString(), "--product", "https://example.com/app"));

        assertThat(run.exitCode()).as(run.err()).isZero();
        JsonNode document = MAPPER.readTree(Files.readString(output));
        assertThat(document.path("statements").path(0).path("products").path(0).path("@id").asText())
                .isEqualTo("https://example.com/app");
    }

    @Test
    void exportNeedsAProductWhenTheSbomNamesNone() throws IOException {
        writeConfig();
        Files.writeString(repo.resolve("bom.json"), TestResources.text("/sboms/cyclonedx-1.6-minimal.json")
                .replace("\"purl\": \"" + PRODUCT + "\"", "\"description\": \"no purl\""));
        Path output = dir.resolve("vex.openvex.json");

        CliHarness.Run run = cli.run(vex("export", "--author", "Example Corp", "--output", output.toString()));
        CliHarness.Run agent = cli.run(AGENT, vex("export", "--author", "Example Corp", "--output",
                output.toString()));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: The SBOM names no package URL for the product itself.")
                .contains("--product");
        assertThat(agent.exitCode()).isEqualTo(2);
        SchemaAssert.assertValid(Schemas.resource("error"), agent.out());
        assertThat(MAPPER.readTree(agent.out()).path("error").path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(output).doesNotExist();
    }

    @Test
    void exportNeedsAnAuthorAndAnOutputFile() {
        CliHarness.Run noAuthor = cli.run(vex("export", "--output", dir.resolve("v.json").toString()));
        CliHarness.Run noOutput = cli.run(vex("export", "--author", "Example Corp"));
        CliHarness.Run blank = cli.run(vex("export", "--author", " ", "--output", dir.resolve("v.json").toString()));

        assertThat(noAuthor.exitCode()).isEqualTo(2);
        assertThat(noAuthor.err()).contains("--author");
        assertThat(noOutput.exitCode()).isEqualTo(2);
        assertThat(noOutput.err()).contains("--output");
        assertThat(blank.exitCode()).isEqualTo(2);
        assertThat(blank.err()).contains("error WX-CONFIG: --author is empty.");
    }

    // import

    @Test
    void importShowsWhatItWouldAddAndWritesNothingWithoutWrite() throws IOException {
        writeConfig();
        String before = Files.readString(repo.resolve(".witnyx.yml"));
        Path document = openVex();

        CliHarness.Run run = cli.run(vex("import", document.toString()));

        assertThat(run.exitCode()).as(run.err()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "would add CVE-2021-45046 for " + LOG4J_SHIPPED + ": vulnerable_code_not_in_execute_path, "
                        + "assessed by Acme PSIRT (OpenVEX), expires " + TODAY.plusMonths(12),
                "skipped CVE-2024-0001 for pkg:npm/%40angular/core@17.0.0: its status is affected; only "
                        + "not_affected statements are imported",
                "nothing written: without --write, witnyx vex import only shows what it would add",
                "next: Run witnyx vex import again with --write to add 1 pending entry to .witnyx.yml");
        assertThat(Files.readString(repo.resolve(".witnyx.yml"))).isEqualTo(before);
    }

    @Test
    void importWithWriteAddsPendingEntriesAndKeepsTheComments() throws IOException {
        writeConfig();
        String before = Files.readString(repo.resolve(".witnyx.yml"));
        Path document = openVex();

        CliHarness.Run run = cli.run(vex("import", document.toString(), "--write", "--expires",
                TODAY.plusMonths(6).toString()));

        assertThat(run.exitCode()).as(run.err()).isZero();
        Path file = repo.resolve(".witnyx.yml");
        assertThat(run.out().lines()).containsExactly(
                "added CVE-2021-45046 for " + LOG4J_SHIPPED + ": vulnerable_code_not_in_execute_path, "
                        + "assessed by Acme PSIRT (OpenVEX), expires " + TODAY.plusMonths(6),
                "skipped CVE-2024-0001 for pkg:npm/%40angular/core@17.0.0: its status is affected; only "
                        + "not_affected statements are imported",
                "wrote " + file + ": 1 pending entry added",
                "next: Have a person check each new entry in .witnyx.yml against how the product uses the "
                        + "component, then fill in approvedBy and approvedOn to approve it");
        String after = Files.readString(file);
        assertThat(after).startsWith(before);
        WitnyxConfig config = new ConfigLoader().load(file);
        assertThat(config.notAffected()).hasSize(3);
        NotAffectedEntry added = config.notAffected().get(2);
        assertThat(added.id()).isEqualTo("CVE-2021-45046");
        assertThat(added.component().canonical()).isEqualTo(LOG4J_SHIPPED);
        assertThat(added.approved()).isFalse();
        assertThat(added.approvedOn()).isNull();
        assertThat(added.assessedBy()).isEqualTo("Acme PSIRT (OpenVEX)");
        assertThat(added.expires()).isEqualTo(TODAY.plusMonths(6));
        assertThat(added.note()).isEqualTo("From acme.openvex.json (https://acme.example/vex/2026-001), statement "
                + "of 2026-11-01, as part of pkg:maven/com.acme/widget@3.0.0: Widget never passes user input to a "
                + "logger.");
    }

    @Test
    void importWithWriteCreatesTheConfigWhenThereIsNone() throws IOException {
        Path document = openVex();

        CliHarness.Run run = cli.run(vex("import", document.toString(), "--write"));

        assertThat(run.exitCode()).as(run.err()).isZero();
        WitnyxConfig config = new ConfigLoader().load(repo.resolve(".witnyx.yml"));
        assertThat(config.notAffected()).singleElement()
                .satisfies(entry -> assertThat(entry.approved()).isFalse());
    }

    @Test
    void importSkipsAnEntryTheConfigAlreadyHas() throws IOException {
        Files.writeString(repo.resolve(".witnyx.yml"), """
                version: 1
                notAffected:
                  - id: cve-2021-45046
                    component: %s
                    justification: vulnerable_code_not_present
                    assessedBy: Security team
                    approvedBy:
                    approvedOn:
                    expires: %s
                """.formatted(LOG4J_SHIPPED, TODAY.plusDays(30)));
        String before = Files.readString(repo.resolve(".witnyx.yml"));
        Path document = openVex();

        CliHarness.Run run = cli.run(vex("import", document.toString(), "--write"));

        assertThat(run.exitCode()).as(run.err()).isZero();
        assertThat(run.out().lines()).contains(
                "skipped CVE-2021-45046 for " + LOG4J_SHIPPED + ": already in .witnyx.yml",
                "nothing written: no statement can become an entry");
        assertThat(Files.readString(repo.resolve(".witnyx.yml"))).isEqualTo(before);
    }

    @Test
    void importRefusesAConfigThatIsASymbolicLink() throws IOException {
        Path elsewhere = Files.writeString(dir.resolve("elsewhere.yml"), "version: 1\n");
        link(repo.resolve(".witnyx.yml"), elsewhere);
        Path document = openVex();

        CliHarness.Run run = cli.run(vex("import", document.toString(), "--write"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: ").contains("is a symbolic link");
        assertThat(Files.readString(elsewhere)).isEqualTo("version: 1\n");
        assertThat(Files.isSymbolicLink(repo.resolve(".witnyx.yml"))).isTrue();
    }

    @Test
    void importInAgentModePrintsTheSummaryAndAsksForTheUsersAgreement() throws IOException {
        Path document = openVex();

        CliHarness.Run run = cli.run(AGENT, vex("import", document.toString()));

        assertThat(run.exitCode()).as(run.err()).isZero();
        SchemaAssert.assertValid(Schemas.resource("vex"), run.out());
        JsonNode summary = MAPPER.readTree(run.out());
        assertThat(summary.path("command").asText()).isEqualTo("import");
        assertThat(summary.path("written").asBoolean()).isFalse();
        assertThat(summary.path("source").path("format").asText()).isEqualTo("openvex");
        assertThat(summary.path("source").path("id").asText()).isEqualTo("https://acme.example/vex/2026-001");
        assertThat(summary.path("source").path("author").asText()).isEqualTo("Acme PSIRT");
        JsonNode statement = summary.path("statements").path(0);
        assertThat(statement.path("component").asText()).isEqualTo(LOG4J_SHIPPED);
        assertThat(statement.path("assessedBy").asText()).isEqualTo("Acme PSIRT (OpenVEX)");
        assertThat(statement.path("expires").asText()).isEqualTo(TODAY.plusMonths(12).toString());
        assertThat(summary.path("skipped")).hasSize(1);
        assertThat(texts(summary.path("nextActions"))).containsExactly(
                "Ask the user before adding 1 pending entry to .witnyx.yml; with their agreement, run witnyx vex "
                        + "import again with --write");
        assertThat(run.err()).isEqualTo("witnyx: nothing was written; without --write import only shows what it "
                + "would add" + System.lineSeparator());
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();
    }

    @Test
    void importReadsACycloneDxVex() throws IOException {
        Path document = Files.writeString(dir.resolve("supplier.cdx.json"), """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.7",
                  "serialNumber": "urn:uuid:9d3c1a2b-1111-4222-8333-944455556666",
                  "version": 1,
                  "metadata": {"manufacturer": {"name": "Apache Logging"}},
                  "components": [
                    {"type": "library", "bom-ref": "log4j", "name": "log4j-core", "purl": "%s"}
                  ],
                  "vulnerabilities": [
                    {
                      "id": "CVE-2021-44228",
                      "analysis": {"state": "not_affected", "justification": "code_not_reachable",
                                   "detail": "The lookup is never reached."},
                      "affects": [{"ref": "log4j"}]
                    }
                  ]
                }
                """.formatted(LOG4J_SHIPPED));

        CliHarness.Run run = cli.run(AGENT, vex("import", document.toString(), "--write"));

        assertThat(run.exitCode()).as(run.err()).isZero();
        SchemaAssert.assertValid(Schemas.resource("vex"), run.out());
        JsonNode summary = MAPPER.readTree(run.out());
        assertThat(summary.path("written").asBoolean()).isTrue();
        assertThat(summary.path("source").path("format").asText()).isEqualTo("cyclonedx");
        NotAffectedEntry added = new ConfigLoader().load(repo.resolve(".witnyx.yml")).notAffected().getFirst();
        assertThat(added.justification()).isEqualTo("vulnerable_code_not_in_execute_path");
        assertThat(added.assessedBy()).isEqualTo("Apache Logging (CycloneDX VEX)");
        assertThat(added.note()).contains("CycloneDX justification code_not_reachable");
        assertThat(run.err()).isEmpty();
    }

    @Test
    void importRefusesAFileThatIsNoVexDocument() throws IOException {
        Path document = Files.writeString(dir.resolve("notes.json"), "{\"hello\": \"world\"}");

        CliHarness.Run run = cli.run(vex("import", document.toString()));
        CliHarness.Run agent = cli.run(AGENT, vex("import", document.toString()));
        CliHarness.Run missing = cli.run(vex("import", dir.resolve("missing.json").toString()));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: ");
        assertThat(agent.exitCode()).isEqualTo(2);
        SchemaAssert.assertValid(Schemas.resource("error"), agent.out());
        assertThat(missing.exitCode()).isEqualTo(2);
        assertThat(missing.err()).contains("error WX-CONFIG: " + dir.resolve("missing.json") + " does not exist.");
    }

    @Test
    void importRefusesAnExpiryInThePastOrMoreThanTwelveMonthsAway() throws IOException {
        Path document = openVex();

        CliHarness.Run past = cli.run(vex("import", document.toString(), "--expires", TODAY.toString()));
        CliHarness.Run far = cli.run(vex("import", document.toString(), "--expires",
                TODAY.plusMonths(12).plusDays(1).toString()));
        CliHarness.Run garbled = cli.run(vex("import", document.toString(), "--expires", "soon"));

        assertThat(past.exitCode()).isEqualTo(2);
        assertThat(past.err()).contains("error WX-CONFIG: --expires must be after today (" + TODAY + ").");
        assertThat(far.exitCode()).isEqualTo(2);
        assertThat(far.err()).contains("error WX-CONFIG: --expires must be at most 12 months away");
        assertThat(garbled.exitCode()).isEqualTo(2);
        assertThat(garbled.err()).contains("error WX-CONFIG: --expires 'soon' is not a date (use YYYY-MM-DD).");
    }

    @Test
    void outsideTextIsMadeSafeOnTheTerminal() throws IOException {
        String bidi = new String(Character.toChars(0x202E));
        Path document = Files.writeString(dir.resolve("odd.openvex.json"), """
                {
                  "@context": "https://openvex.dev/ns/v0.2.0",
                  "@id": "https://acme.example/vex/odd",
                  "author": "Acme",
                  "timestamp": "2026-11-01T10:00:00Z",
                  "version": 1,
                  "statements": [
                    {"vulnerability": {"name": "CVE-2021-44228%s"},
                     "products": [{"@id": "%s"}],
                     "status": "not_affected", "justification": "made_up"}
                  ]
                }
                """.formatted("\\u202e", LOG4J_SHIPPED));

        CliHarness.Run run = cli.run(vex("import", document.toString()));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).doesNotContain(bidi).contains("unknown justification made_up");
    }
}
