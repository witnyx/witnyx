package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import com.witnyx.core.checks.DisclosureCheck;
import com.witnyx.core.policy.ConfigLoader;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class InitCommandTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String WORKFLOW = ".github/workflows/release-security-check.yml";
    private static final Environment AGENT = CliHarness.env(Map.of("CLAUDECODE", "1"));

    @TempDir
    Path dir;

    private CliHarness cli;
    private Path repo;

    @BeforeEach
    void setUp() throws IOException {
        cli = new CliHarness(dir);
        repo = Files.createDirectory(dir.resolve("repo"));
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    private String[] init(String... flags) {
        return Stream.concat(Stream.of("init", "--repo-dir", repo.toString()), Stream.of(flags))
                .toArray(String[]::new);
    }

    /** Creates a symbolic link, or skips the test where the file system cannot (as CheckCommandTest does). */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    private static List<String> texts(JsonNode array) {
        List<String> texts = new ArrayList<>();
        array.forEach(node -> texts.add(node.asText()));
        return texts;
    }

    @Test
    void createsTheThreeFilesFromTheTemplates() {
        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "created .witnyx.yml",
                "created SECURITY.md",
                "created " + WORKFLOW,
                "next: " + InitCommand.CONTACT_ACTION);
        assertThat(run.err()).isEmpty();
        assertThat(repo.resolve(".witnyx.yml")).hasContent(InitCommand.template("witnyx.yml"));
        assertThat(repo.resolve("SECURITY.md")).hasContent(InitCommand.template("SECURITY.md"));
        assertThat(repo.resolve(WORKFLOW)).hasContent(InitCommand.template("release-security-check.yml"));
    }

    @Test
    void neverOverwritesAnExistingFile() throws IOException {
        Files.writeString(repo.resolve("SECURITY.md"), "# Our policy\n");

        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "created .witnyx.yml",
                "kept SECURITY.md: it already exists",
                "created " + WORKFLOW);
        assertThat(repo.resolve("SECURITY.md")).hasContent("# Our policy");
    }

    @Test
    void aSecondRunKeepsEveryFile() throws IOException {
        cli.run(init());
        Files.writeString(repo.resolve(".witnyx.yml"), "version: 1\nfailOn: [none]\n");

        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "kept .witnyx.yml: it already exists",
                "kept SECURITY.md: it already exists",
                "kept " + WORKFLOW + ": it already exists");
        assertThat(repo.resolve(".witnyx.yml")).hasContent("version: 1\nfailOn: [none]");
    }

    @Test
    void keepsALinkAndWritesNothingThroughIt(@TempDir Path outside) {
        Path target = outside.resolve("SECURITY.md");
        link(repo.resolve("SECURITY.md"), target);

        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).contains("kept SECURITY.md: it is a symbolic link");
        assertThat(repo.resolve("SECURITY.md")).isSymbolicLink();
        assertThat(target).doesNotExist();
    }

    @Test
    void createsNothingBelowAFolderThatIsALink(@TempDir Path outside) {
        link(repo.resolve(".github"), outside);

        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).contains("kept " + WORKFLOW + ": .github is a symbolic link");
        assertThat(outside.resolve("workflows")).doesNotExist();
    }

    @Test
    void keepsAFileWhoseFolderIsAFile() throws IOException {
        Files.writeString(repo.resolve(".github"), "not a folder");

        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).contains("kept " + WORKFLOW + ": .github is not a folder");
    }

    @Test
    void inAgentModeWithoutWriteItPrintsThePlanAndWritesNothing() throws IOException {
        CliHarness.Run run = cli.run(AGENT, init());

        assertThat(run.exitCode()).isZero();
        try (Stream<Path> files = Files.list(repo)) {
            assertThat(files).isEmpty();
        }
        SchemaAssert.assertValid(Schemas.resource("init"), run.out());
        assertThat(run.out().chars()).allMatch(c -> c < 0x80);
        JsonNode plan = MAPPER.readTree(run.out());
        assertThat(plan.path("schema").asText()).isEqualTo(InitCommand.SCHEMA);
        assertThat(plan.path("files").findValuesAsText("path"))
                .containsExactly(".witnyx.yml", "SECURITY.md", WORKFLOW);
        assertThat(plan.path("files").findValuesAsText("status")).containsExactly("planned", "planned", "planned");
        assertThat(texts(plan.path("nextActions")))
                .containsExactly(InitCommand.WRITE_ACTION, InitCommand.CONTACT_ACTION);
        assertThat(run.err().lines())
                .containsExactly("witnyx: nothing was written; without --write init only prints its plan");
    }

    @Test
    void inAgentModeWithWriteItCreatesTheFiles() throws IOException {
        CliHarness.Run run = cli.run(init("--agent", "--write"));

        assertThat(run.exitCode()).isZero();
        SchemaAssert.assertValid(Schemas.resource("init"), run.out());
        JsonNode plan = MAPPER.readTree(run.out());
        assertThat(plan.path("files").findValuesAsText("status")).containsExactly("created", "created", "created");
        assertThat(texts(plan.path("nextActions"))).containsExactly(InitCommand.CONTACT_ACTION);
        assertThat(run.err()).isEmpty();
        assertThat(repo.resolve(WORKFLOW)).hasContent(InitCommand.template("release-security-check.yml"));
    }

    @Test
    void inAgentModeAKeptFileGivesItsReason() throws IOException {
        Files.writeString(repo.resolve("SECURITY.md"), "# Ours\n");

        CliHarness.Run run = cli.run(AGENT, init());

        SchemaAssert.assertValid(Schemas.resource("init"), run.out());
        JsonNode plan = MAPPER.readTree(run.out());
        assertThat(plan.path("files").get(1).path("status").asText()).isEqualTo("kept");
        assertThat(plan.path("files").get(1).path("reason").asText()).isEqualTo("it already exists");
        assertThat(texts(plan.path("nextActions"))).containsExactly(InitCommand.WRITE_ACTION);
    }

    @Test
    void inAgentModeWithEveryFileKeptItSaysSo() {
        cli.run(init());

        CliHarness.Run run = cli.run(init("--agent", "--write"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.err().lines()).containsExactly("witnyx: nothing was written; every file was kept");
    }

    @Test
    void noAgentWritesTheFilesEvenWhenAnAgentIsDetected() {
        CliHarness.Run run = cli.run(AGENT, init("--no-agent"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).startsWith("created .witnyx.yml");
        assertThat(repo.resolve("SECURITY.md")).isRegularFile();
    }

    @Test
    void aRepoDirThatIsNotAFolderIsAConfigError() throws IOException {
        String missing = dir.resolve("missing").toString();

        CliHarness.Run human = cli.run("init", "--repo-dir", missing);
        CliHarness.Run agent = cli.run(AGENT, "init", "--repo-dir", missing);

        assertThat(human.exitCode()).isEqualTo(2);
        assertThat(human.err()).contains("error WX-CONFIG: --repo-dir is not a directory: " + missing);
        assertThat(human.out()).isEmpty();
        assertThat(agent.exitCode()).isEqualTo(2);
        SchemaAssert.assertValid(Schemas.resource("error"), agent.out());
        assertThat(MAPPER.readTree(agent.out()).path("error").path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(agent.err().lines())
                .containsExactly("witnyx: error WX-CONFIG: --repo-dir is not a directory: " + missing);
    }

    @Test
    void aFailureNamesTheFilesCreatedBeforeIt() throws IOException {
        Path github = Files.createDirectory(repo.resolve(".github"));
        try {
            Files.setPosixFilePermissions(github, java.nio.file.attribute.PosixFilePermissions.fromString("r-xr-xr-x"));
        } catch (UnsupportedOperationException e) {
            Assumptions.abort("POSIX permissions are not supported here");
        }
        try {
            Assumptions.assumeFalse(Files.isWritable(github), "the folder is still writable (running as root?)");

            CliHarness.Run human = cli.run(init());
            Files.delete(repo.resolve(".witnyx.yml"));
            Files.delete(repo.resolve("SECURITY.md"));
            CliHarness.Run agent = cli.run(AGENT, init("--write"));

            assertThat(human.exitCode()).isEqualTo(2);
            assertThat(human.err()).contains("error WX-CONFIG: Could not create " + WORKFLOW)
                    .contains("Created before the failure: .witnyx.yml, SECURITY.md.")
                    .contains("hint:").contains("run witnyx init again");
            assertThat(agent.exitCode()).isEqualTo(2);
            SchemaAssert.assertValid(Schemas.resource("error"), agent.out());
            assertThat(MAPPER.readTree(agent.out()).path("error").path("message").asText())
                    .contains("Created before the failure: .witnyx.yml, SECURITY.md.");
            assertThat(agent.err().lines()).hasSize(1);
        } finally {
            Files.setPosixFilePermissions(github,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x"));
        }
    }

    @Test
    void theConfigTemplateLoadsAndMatchesTheSchema() throws IOException {
        String template = InitCommand.template("witnyx.yml");

        WitnyxConfig config = new ConfigLoader().parse(template, ".witnyx.yml");

        assertThat(config.failOn()).containsExactly("exploited");
        assertThat(config.notAffected()).isEmpty();
        assertThat(SchemaAssert.problems(Schemas.resource("config"), new YAMLMapper().readTree(template))).isEmpty();
    }

    @Test
    void theNotAffectedExampleLeavesApprovalToAPerson() throws IOException {
        String template = InitCommand.template("witnyx.yml");
        // The commented-out example, uncommented: it must load, match the schema and stay pending.
        String example = template.substring(template.indexOf("# notAffected:")).lines()
                .map(line -> line.startsWith("# ") ? line.substring(2) : line)
                .collect(Collectors.joining("\n", "version: 1\n", "\n"));

        WitnyxConfig config = new ConfigLoader().parse(example, ".witnyx.yml");

        assertThat(template).contains("Only a person fills in approvedBy").containsPattern("(?m)^#\\s+approvedBy:$");
        assertThat(config.notAffected()).singleElement().satisfies(entry -> assertThat(entry.approved()).isFalse());
        assertThat(SchemaAssert.problems(Schemas.resource("config"), new YAMLMapper().readTree(example))).isEmpty();
    }

    @Test
    void theProductExampleDeclaresASupportPeriodOnlyWhenAPersonUncommentsIt() throws IOException {
        String template = InitCommand.template("witnyx.yml");
        // The commented-out product example, uncommented: it must load and match the schema.
        String example = template.substring(template.indexOf("# product:")).lines()
                .takeWhile(line -> line.startsWith("# "))
                .map(line -> line.substring(2))
                .collect(Collectors.joining("\n", "version: 1\n", "\n"));

        WitnyxConfig config = new ConfigLoader().parse(example, ".witnyx.yml");

        assertThat(config.product().supportUntil().text()).isEqualTo("2031-12");
        assertThat(SchemaAssert.problems(Schemas.resource("config"), new YAMLMapper().readTree(example))).isEmpty();
        assertThat(new ConfigLoader().parse(template, ".witnyx.yml").product()).isNull();
    }

    @Test
    void theSecurityTemplateNamesNoContact() {
        assertThat(DisclosureCheck.hasContact(InitCommand.template("SECURITY.md"))).isFalse();
    }

    @Test
    void theDisclosureCheckStillAsksForAContactWhenOnlyTheTemplateIsThere(@TempDir Path elsewhere)
            throws IOException {
        Files.writeString(cli.dir().resolve("SECURITY.md"), InitCommand.template("SECURITY.md"));
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", elsewhere, "bom.json");
        Path report = elsewhere.resolve("report.json");

        cli.run(cli.checkArgs("check", sbom.toString(), "--output", "json=" + report));

        JsonNode json = MAPPER.readTree(report.toFile());
        assertThat(json.path("disclosure").path("securityMd").asText()).isEqualTo("no-contact");
        assertThat(texts(json.path("nextActions")))
                .contains("Add a security contact (email address or URL) to SECURITY.md");
    }

    @Test
    void theWorkflowRunsTheActionWithAPinnedCheckoutAndTheCodeScanningPermission() {
        assertThat(InitCommand.template("release-security-check.yml")).isEqualTo("""
                name: Release security check
                on: [push, pull_request]
                permissions:
                  contents: read
                jobs:
                  check:
                    runs-on: ubuntu-latest
                    permissions:
                      contents: read
                      security-events: write # code scanning; a private repository also needs GitHub Code Security
                    steps:
                      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
                        with:
                          persist-credentials: false
                      - uses: witnyx/check@v1
                """);
    }

    @Test
    void theTemplatesArePrintableAscii() {
        for (InitCommand.Template template : InitCommand.TEMPLATES) {
            assertThat(InitCommand.template(template.resource()).chars())
                    .as(template.resource())
                    .allMatch(c -> c == '\n' || (c >= 0x20 && c < 0x7F));
        }
    }

    @Test
    void theMainHelpListsInit() {
        assertThat(cli.run("--help").out()).containsPattern("(?m)^\\s+init\\s");
    }

    @Test
    void aRepoDirThatIsNotAFolderIsExactlyTheErrorAndItsHint() throws IOException {
        String missing = dir.resolve("missing").toString();
        String hint = "Point --repo-dir at the repository root, or leave it out to use the current directory.";

        CliHarness.Run human = cli.run("init", "--repo-dir", missing);
        CliHarness.Run agent = cli.run(AGENT, "init", "--repo-dir", missing);

        assertThat(human.err().lines())
                .containsExactly("error WX-CONFIG: --repo-dir is not a directory: " + missing, "hint: " + hint);
        assertThat(MAPPER.readTree(agent.out()).path("error").path("hint").asText()).isEqualTo(hint);
    }

    @Test
    void createsNothingBelowALinkedWorkflowsFolder(@TempDir Path outside) throws IOException {
        Files.createDirectory(repo.resolve(".github"));
        link(repo.resolve(".github/workflows"), outside);

        CliHarness.Run run = cli.run(init());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).contains("kept " + WORKFLOW + ": .github/workflows is a symbolic link");
        try (Stream<Path> files = Files.list(outside)) {
            assertThat(files).isEmpty();
        }
    }

    @Test
    void aLinkedRepoDirIsFollowedBecauseTheOperatorNamedIt(@TempDir Path elsewhere) {
        Path linked = elsewhere.resolve("linked-repo");
        link(linked, repo);

        CliHarness.Run run = cli.run("init", "--repo-dir", linked.toString());

        assertThat(run.exitCode()).isZero();
        assertThat(repo.resolve(".witnyx.yml")).isRegularFile();
        assertThat(repo.resolve(WORKFLOW)).isRegularFile();
    }
}
