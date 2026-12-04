package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.diff.Diff;
import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DiffCommandTest {

    private static final String SCHEMA = "/com/witnyx/core/schemas/diff-v1.json";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private CliHarness cli;
    private String oldSbom;
    private String newSbom;
    private String oldReport;
    private String newReport;

    @BeforeEach
    void files() throws IOException {
        cli = new CliHarness(dir);
        oldSbom = TestResources.copyTo("/sboms/bsi-complete-1.6.json", dir, "old-bom.json").toString();
        newSbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json").toString();
        oldReport = write("old-report.json", new JsonReportWriter().write(SampleReports.passing()));
        newReport = write("witnyx-report.json", new JsonReportWriter().write(SampleReports.failing()));
    }

    @AfterEach
    void close() {
        cli.close();
    }

    @Test
    void theShortFormComparesTwoSbomsAsText() {
        CliHarness.Run run = cli.run("diff", oldSbom, newSbom);

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).startsWith("Witnyx diff").contains("\nComponents: ").contains("\nCompleteness ");
        assertThat(run.err()).isEmpty();
    }

    @Test
    void theLongFormTakesAnSbomAndAReportOnEachSide() {
        CliHarness.Run run = cli.run("diff", "--old", oldSbom, "--old", oldReport, "--new", newReport, "--new",
                newSbom);

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).contains("\nComponents: ").contains("\nFindings: 1 new (1 actively exploited)");
    }

    @Test
    void theFilesOfEachFormatAreWritten() throws IOException {
        Path json = dir.resolve("out/diff.json");
        Path markdown = dir.resolve("out/diff.md");
        Path text = dir.resolve("out/diff.txt");

        CliHarness.Run run = cli.run("diff", oldReport, newReport, "--output", "json=" + json,
                "--output", "markdown=" + markdown, "--output", "text=" + text);

        assertThat(run.exitCode()).isZero();
        SchemaAssert.assertValid(SCHEMA, Files.readString(json));
        assertThat(Files.readString(markdown)).startsWith("## Witnyx diff");
        assertThat(Files.readString(text)).isEqualTo(run.out());
    }

    @Test
    void agentModePrintsOnlyTheDiffDocument() throws IOException {
        CliHarness.Run run = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")), "diff", oldSbom, newSbom);

        assertThat(run.exitCode()).isZero();
        JsonNode document = MAPPER.readTree(run.out());
        assertThat(document.path("schema").asText()).isEqualTo(Diff.SCHEMA);
        SchemaAssert.assertValid(SCHEMA, run.out());
        assertThat(run.out().chars().allMatch(c -> c < 0x80)).isTrue();
        assertThat(run.err().lines()).allMatch(line -> line.startsWith("witnyx: "));
        assertThat(run.err()).contains("witnyx: comparing ").contains("witnyx: done: ");
    }

    @Test
    void aMissingFileIsTheErrorDocumentInAgentMode() throws IOException {
        CliHarness.Run run = cli.run("diff", "--agent", oldSbom, dir.resolve("gone.json").toString());

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode error = MAPPER.readTree(run.out());
        assertThat(error.path("schema").asText()).isEqualTo(ErrorReport.SCHEMA);
        assertThat(error.path("error").path("code").asText()).isEqualTo("WX-SBOM-NOT-FOUND");
    }

    @Test
    void aMissingFileIsAnErrorForAPerson() {
        CliHarness.Run run = cli.run("diff", oldSbom, dir.resolve("gone.json").toString());

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.out()).isEmpty();
        assertThat(run.err()).startsWith("error WX-SBOM-NOT-FOUND: File not found: ");
    }

    @Test
    void theShortFormCannotBeMixedWithTheLongForm() {
        CliHarness.Run run = cli.run("diff", oldSbom, newSbom, "--old", oldReport);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: Give the two sides either as OLD NEW or with --old and "
                + "--new, not both.");
    }

    @Test
    void oneFileIsNotEnough() {
        CliHarness.Run run = cli.run("diff", oldSbom);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: diff needs two sides: the old one and the new one.");
    }

    @Test
    void theLongFormNeedsBothSides() {
        CliHarness.Run run = cli.run("diff", "--old", oldSbom);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: diff needs --new too.");
    }

    @Test
    void nothingToCompareIsAnArgumentError() {
        CliHarness.Run run = cli.run("diff", oldSbom, newReport);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: Nothing to compare: the old side has only an SBOM and "
                + "the new side only a report.");
    }

    @Test
    void twoSbomsOnOneSideAreRefused() {
        CliHarness.Run run = cli.run("diff", "--old", oldSbom, "--old", newSbom, "--new", newSbom);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: --old names two SBOMs: ");
    }

    @Test
    void htmlAndSarifAreRefused() {
        CliHarness.Run html = cli.run("diff", oldSbom, newSbom, "--output", "html=" + dir.resolve("d.html"));
        CliHarness.Run sarif = cli.run("diff", oldSbom, newSbom, "--output", "sarif=" + dir.resolve("d.sarif"));

        assertThat(html.exitCode()).isEqualTo(2);
        assertThat(html.err()).contains("error WX-CONFIG: --output 'html=").contains("diff writes only text, "
                + "markdown and json");
        assertThat(sarif.exitCode()).isEqualTo(2);
        assertThat(Files.exists(dir.resolve("d.html"))).isFalse();
    }

    @Test
    void aJsonFileGetsTheErrorDocumentWhenTheFilesCannotBeCompared() throws IOException {
        Path json = dir.resolve("diff.json");

        CliHarness.Run run = cli.run("diff", oldSbom, newReport, "--output", "json=" + json);

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(MAPPER.readTree(json.toFile()).path("error").path("code").asText()).isEqualTo("WX-CONFIG");
    }

    @Test
    void noColorPrintsAscii() {
        CliHarness.Run run = cli.run(CliHarness.env(Map.of("NO_COLOR", "1")), "diff", oldSbom, newSbom);

        assertThat(run.out()).contains(" -> ").doesNotContain("→");
    }

    @Test
    void theHelpReferenceListsExitCodesZeroAndTwo() throws IOException {
        CliHarness.Run run = cli.run("diff", "--help", "--format", "json");

        JsonNode help = MAPPER.readTree(run.out());
        assertThat(help.path("command").asText()).isEqualTo("witnyx diff");
        assertThat(help.path("exitCodes")).extracting(e -> e.path("code").asInt()).containsExactly(0, 2);
    }

    private String write(String name, String content) throws IOException {
        Path file = dir.resolve(name);
        Files.writeString(file, content);
        return file.toString();
    }
}
