package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.mcp.McpContext;
import com.witnyx.cli.mcp.ReportCache;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** propose_not_affected through the MCP server (Plan 5 rulings 8, 9 and 12; spec §8.3 and §12.3). */
class ProposeNotAffectedToolTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    /** The server's clock: noon today, so the expiry window is exact and the feeds' cache sees a real date. */
    private static final LocalDate TODAY = LocalDate.now(ZoneOffset.UTC);
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core";

    @TempDir
    Path dir;

    private Path repo;
    private CliHarness cli;
    private McpTestClient client;

    @BeforeEach
    void setUp() throws IOException {
        repo = Files.createDirectory(dir.resolve("repo")).toRealPath(); // the server's root is a real path
        cli = new CliHarness(dir);
        FeedUrls feeds = FeedUrls.of(cli.server().baseUri(), cli.server().baseUri().resolve("/kev.json"),
                cli.server().baseUri().resolve("/euvd.json"), cli.server().baseUri().resolve("/eol.json"));
        Clock clock = Clock.fixed(TODAY.atTime(12, 0).toInstant(ZoneOffset.UTC), ZoneOffset.UTC);
        client = McpTestClient.start(new McpContext(repo, cli.cacheDir(), Duration.ofSeconds(30), feeds, clock,
                new ReportCache()));
        client.initialize("test-agent");
    }

    @AfterEach
    void tearDown() {
        client.close();
        cli.close();
    }

    /** Valid arguments for Log4Shell in log4j-core, without a version: every version is covered. */
    private static Map<String, Object> arguments() {
        Map<String, Object> arguments = new HashMap<>();
        arguments.put("id", "CVE-2021-44228");
        arguments.put("component", LOG4J);
        arguments.put("justification", "vulnerable_code_not_in_execute_path");
        arguments.put("note", "We never log user input.");
        arguments.put("assessedBy", "test-agent (agent)");
        arguments.put("expires", TODAY.plusMonths(6).toString());
        return arguments;
    }

    private static Map<String, Object> with(String name, Object value) {
        Map<String, Object> arguments = arguments();
        arguments.put(name, value);
        return arguments;
    }

    /** The tool's one text content item, parsed; it must be ASCII JSON. */
    private static JsonNode document(JsonNode result) throws IOException {
        assertThat(result.path("content")).hasSize(1);
        String text = result.path("content").get(0).path("text").asText();
        assertThat(text.chars()).as("ASCII JSON").allMatch(c -> c < 0x80);
        return MAPPER.readTree(text);
    }

    /** The error of a refused call: isError, and the error document with WX-CONFIG. */
    private JsonNode refused(Map<String, Object> arguments) throws IOException {
        JsonNode result = client.call("propose_not_affected", arguments);
        assertThat(result.path("isError").asBoolean()).isTrue();
        JsonNode error = document(result).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        return error;
    }

    private WitnyxConfig config() {
        return new ConfigLoader().loadFromRepository(repo);
    }

    @Test
    void theToolHasAClosedSchemaWithoutApprovalFields() throws IOException {
        JsonNode tool = null;
        for (JsonNode candidate : client.listTools().path("tools")) {
            if (candidate.path("name").asText().equals("propose_not_affected")) {
                tool = candidate;
            }
        }
        assertThat(tool).as("propose_not_affected in tools/list").isNotNull();
        JsonNode schema = tool.path("inputSchema");

        assertThat(schema.path("additionalProperties").asBoolean(true)).isFalse();
        List<String> properties = new ArrayList<>();
        schema.path("properties").fieldNames().forEachRemaining(properties::add);
        assertThat(properties)
                .containsExactly("id", "component", "justification", "expires", "assessedBy", "note", "repoDir");
        assertThat(schema.path("required").toString())
                .isEqualTo("[\"id\",\"component\",\"justification\",\"expires\",\"assessedBy\"]");
        JsonNode configEnum = MAPPER.readTree(Schemas.get("config"))
                .at("/$defs/notAffected/properties/justification/enum");
        assertThat(schema.at("/properties/justification/enum")).isEqualTo(configEnum);
        assertThat(tool.path("description").asText()).contains("never fills in approvedBy");
        JsonNode annotations = tool.path("annotations");
        assertThat(annotations.path("readOnlyHint").isBoolean()).as(annotations.toString()).isTrue();
        assertThat(annotations.path("readOnlyHint").asBoolean()).as("it writes .witnyx.yml").isFalse();
        assertThat(annotations.path("destructiveHint").isBoolean()).as(annotations.toString()).isTrue();
        assertThat(annotations.path("destructiveHint").asBoolean()).as("it only adds an entry").isFalse();
        assertThat(annotations.path("openWorldHint").isBoolean()).as(annotations.toString()).isTrue();
        assertThat(annotations.path("openWorldHint").asBoolean()).as("it makes no network request").isFalse();
    }

    @Test
    void writesAPendingEntryToANewFile() throws IOException {
        JsonNode result = client.call("propose_not_affected", arguments());

        assertThat(result.path("isError").asBoolean()).isFalse();
        JsonNode document = document(result);
        assertThat(document.path("written").asBoolean()).isTrue();
        Path file = repo.resolve(".witnyx.yml");
        assertThat(document.path("file").asText()).isEqualTo(file.toString());
        assertThat(document.path("entry").toString()).isEqualTo("{\"id\":\"CVE-2021-44228\",\"component\":\""
                + LOG4J + "\",\"justification\":\"vulnerable_code_not_in_execute_path\",\"note\":\"We never log "
                + "user input.\",\"assessedBy\":\"test-agent (agent)\",\"expires\":\"" + TODAY.plusMonths(6) + "\"}");
        assertThat(document.path("diff").asText())
                .startsWith("--- /dev/null\n+++ b/.witnyx.yml\n@@ -0,0 +1,10 @@\n");
        assertThat(document.path("nextActions").get(0).asText()).startsWith("Ask the user to review the new entry");
        assertThat(Files.readString(file)).contains("    approvedBy:\n    approvedOn:\n");
        assertThat(config().notAffected()).containsExactly(new NotAffectedEntry("CVE-2021-44228", Purl.parse(LOG4J),
                "vulnerable_code_not_in_execute_path", "We never log user input.", "test-agent (agent)", null, null,
                TODAY.plusMonths(6)));
    }

    @Test
    void addsTheEntryToTheInitTemplateAndKeepsItsComments() throws IOException {
        String template = InitCommand.template("witnyx.yml");
        Files.writeString(repo.resolve(".witnyx.yml"), template);

        JsonNode document = document(client.call("propose_not_affected", arguments()));

        assertThat(Files.readString(repo.resolve(".witnyx.yml")))
                .startsWith(template + "notAffected:\n  - id: ");
        assertThat(document.path("diff").asText())
                .startsWith("--- a/.witnyx.yml\n+++ b/.witnyx.yml\n")
                .contains("\n #     expires: 2027-05-20\n+notAffected:\n+  - id: CVE-2021-44228\n");
        assertThat(config().failOn()).containsExactly("exploited");
        assertThat(config().notAffected()).singleElement().satisfies(entry -> assertThat(entry.approved()).isFalse());
    }

    @Test
    void aPendingEntryStillFailsTheCheck() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", repo, "bom.json");
        assertThat(client.call("propose_not_affected", arguments()).path("isError").asBoolean()).isFalse();

        JsonNode result = client.call("check_sbom", Map.of("sbom", sbom.toString()));

        assertThat(result.path("isError").asBoolean()).isFalse();
        JsonNode report = document(result);
        assertThat(report.path("result").path("status").asText()).isEqualTo("fail");
        assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
        assertThat(report.path("result").path("triggeredBy").toString()).contains("exploited");
        JsonNode finding = null;
        for (JsonNode candidate : report.path("findings")) {
            if (candidate.path("kind").asText().equals("exploited")) {
                finding = candidate;
            }
        }
        assertThat(finding).as("the exploited finding").isNotNull();
        assertThat(finding.path("status").asText()).isEqualTo("pending_review");
        JsonNode assessment = finding.path("details").path("assessment");
        assertThat(assessment.path("assessedBy").asText()).isEqualTo("test-agent (agent)");
        assertThat(assessment.has("approvedBy")).isFalse();
        assertThat(report.path("regulatoryNote").path("text").asText()).isEqualTo(RegulatoryNote.TEXT);
    }

    /**
     * explain_finding uses this session's last check_sbom report, which a written proposal makes stale. Afterwards
     * the report is gone, so explain_finding runs a new check and shows the finding pending review, not active.
     */
    @Test
    void explainFindingAfterAProposalIsNotStale() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", repo, "bom.json");
        JsonNode checked = document(client.call("check_sbom", Map.of("sbom", sbom.toString())));
        assertThat(statuses(checked.path("findings"), "CVE-2021-44228")).containsExactly("active");
        assertThat(client.call("propose_not_affected", arguments()).path("isError").asBoolean()).isFalse();
        long queriesBefore = osvQueries();

        JsonNode explained = document(client.call("explain_finding", Map.of("id", "CVE-2021-44228",
                "sbom", sbom.toString())));

        assertThat(osvQueries()).as("a new check").isEqualTo(queriesBefore + 1);

        List<JsonNode> findings = new ArrayList<>();
        explained.path("findings").forEach(item -> findings.add(item.path("finding")));
        assertThat(findings).isNotEmpty().allSatisfy(finding -> {
            assertThat(finding.path("status").asText()).isEqualTo("pending_review");
            assertThat(finding.path("details").path("assessment").path("assessedBy").asText())
                    .isEqualTo("test-agent (agent)");
        });
    }

    private long osvQueries() {
        return cli.server().requests().stream().filter(r -> r.path().equals("/v1/querybatch")).count();
    }

    /** The status of every finding with this id, in order. */
    private static List<String> statuses(JsonNode findings, String id) {
        List<String> statuses = new ArrayList<>();
        for (JsonNode finding : findings) {
            if (finding.path("id").asText().equalsIgnoreCase(id)) {
                statuses.add(finding.path("status").asText());
            }
        }
        return statuses;
    }

    @Test
    void refusesALinkedConfigFile() throws IOException {
        Path outside = Files.writeString(dir.resolve("elsewhere.yml"), "version: 1\n");
        Files.createSymbolicLink(repo.resolve(".witnyx.yml"), outside);

        JsonNode error = refused(arguments());

        assertThat(error.path("message").asText())
                .endsWith(".witnyx.yml is a symbolic link, so nothing was written.");
        assertThat(error.path("hint").asText()).contains("\n- id: CVE-2021-44228\n  component: " + LOG4J + "\n")
                .contains("\n  approvedBy:\n  approvedOn:\n");
        assertThat(outside).hasContent("version: 1\n");
        assertThat(repo.resolve(".witnyx.yml")).isSymbolicLink();
    }

    @Test
    void refusesAFolderInPlaceOfTheFile() throws IOException {
        Files.createDirectory(repo.resolve(".witnyx.yml"));

        assertThat(refused(arguments()).path("message").asText())
                .endsWith(".witnyx.yml is not a regular file, so nothing was written.");
    }

    @ParameterizedTest
    @ValueSource(strings = {"approvedBy", "approvedOn"})
    void refusesApprovalArguments(String name) throws IOException {
        Object value = name.equals("approvedBy") ? "Jane Doe <jane@example.com>" : TODAY.toString();

        JsonNode error = refused(with(name, value));

        assertThat(error.path("message").asText())
                .isEqualTo("propose_not_affected does not take " + name + ": only a person approves an entry.");
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();
    }

    @Test
    void refusesAnUnknownArgument() throws IOException {
        assertThat(refused(with("status", "approved")).path("message").asText())
                .isEqualTo("propose_not_affected has no argument status.");
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();
    }

    @Test
    void expiresMustBeAfterTodayAndAtMost12MonthsAway() throws IOException {
        LocalDate latest = TODAY.plusMonths(12);
        assertThat(refused(with("expires", TODAY.toString())).path("message").asText())
                .isEqualTo("expires must be after today (" + TODAY + ").");
        assertThat(refused(with("expires", latest.plusDays(1).toString())).path("message").asText())
                .isEqualTo("expires must be at most 12 months away (" + latest + " at the latest).");
        for (String bad : List.of("2027-02-30", "+12027-01-01", "20271115", "next year")) {
            assertThat(refused(with("expires", bad)).path("message").asText())
                    .isEqualTo("expires: '" + bad + "' is not a date (use YYYY-MM-DD).");
        }
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();

        for (LocalDate good : List.of(TODAY.plusDays(1), latest)) {
            Path other = Files.createDirectory(repo.resolve("r" + good));
            Map<String, Object> arguments = with("expires", good.toString());
            arguments.put("repoDir", "r" + good);
            assertThat(client.call("propose_not_affected", arguments).path("isError").asBoolean()).isFalse();
            assertThat(new ConfigLoader().loadFromRepository(other).notAffected().getFirst().expires())
                    .isEqualTo(good);
        }
    }

    @Test
    void refusesADuplicateInAnyLetterCase() throws IOException {
        assertThat(client.call("propose_not_affected", arguments()).path("isError").asBoolean()).isFalse();
        String written = Files.readString(repo.resolve(".witnyx.yml"));

        JsonNode error = refused(with("id", "cve-2021-44228"));

        assertThat(error.path("message").asText()).isEqualTo(".witnyx.yml already has a notAffected entry for "
                + "cve-2021-44228 and " + LOG4J + ", so nothing was written.");
        assertThat(repo.resolve(".witnyx.yml")).hasContent(written);
    }

    @Test
    void checksEveryArgument() throws IOException {
        assertThat(refused(with("justification", "not_affected")).path("message").asText())
                .startsWith("justification: 'not_affected' is not one of component_not_present, ");
        assertThat(refused(with("component", "maven/org.example/lib")).path("message").asText())
                .isEqualTo("component: 'maven/org.example/lib' is not a package URL (pkg:type/namespace/name).");
        assertThat(refused(with("id", " ")).path("message").asText()).isEqualTo("id is required.");
        assertThat(refused(with("assessedBy", null)).path("message").asText()).isEqualTo("assessedBy is required.");
        assertThat(refused(with("expires", 20270101)).path("message").asText()).isEqualTo("expires must be text.");
        Files.writeString(repo.resolve("notes.txt"), "not a folder");
        assertThat(refused(with("repoDir", "notes.txt")).path("message").asText())
                .isEqualTo("repoDir is not a directory: " + repo.resolve("notes.txt") + ".");
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();
    }

    /**
     * Audit 2026-12-02: the component must be one package URL, with nothing after it, and no field may be longer
     * than a person can review.
     */
    @Test
    void refusesAComponentWithMoreAfterItAndOverlongValues() throws IOException {
        assertThat(refused(with("component", LOG4J + " and more")).path("message").asText())
                .isEqualTo("component: '" + LOG4J + " and more' is not a package URL (pkg:type/namespace/name).");
        assertThat(refused(with("id", "C".repeat(129))).path("message").asText())
                .isEqualTo("id is longer than 128 characters.");
        assertThat(refused(with("component", LOG4J + "x".repeat(512))).path("message").asText())
                .isEqualTo("component is longer than 512 characters.");
        assertThat(refused(with("assessedBy", "a".repeat(201))).path("message").asText())
                .isEqualTo("assessedBy is longer than 200 characters.");
        assertThat(refused(with("note", "n".repeat(2001))).path("message").asText())
                .isEqualTo("note is longer than 2000 characters.");
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();

        assertThat(client.call("propose_not_affected", with("note", "n".repeat(2000))).path("isError").asBoolean())
                .isFalse();
    }

    @Test
    void repoDirMustStayInsideTheServersFolder() throws IOException {
        Path outside = Files.createDirectory(dir.resolve("outside"));
        Files.createSymbolicLink(repo.resolve("linked"), outside);

        for (String repoDir : List.of(outside.toString(), "../outside", "linked")) {
            assertThat(refused(with("repoDir", repoDir)).path("message").asText()).as(repoDir)
                    .isEqualTo("repoDir is outside the folder this MCP server was started for.");
        }
        assertThat(outside.resolve(".witnyx.yml")).doesNotExist();
        assertThat(repo.resolve(".witnyx.yml")).doesNotExist();
    }

    @Test
    void refusesAFlowListAndWritesNothing() throws IOException {
        Files.writeString(repo.resolve(".witnyx.yml"), "version: 1\nnotAffected: []\n");

        JsonNode error = refused(arguments());

        assertThat(error.path("message").asText()).contains("is not a block list");
        assertThat(error.path("hint").asText()).contains("\n- id: CVE-2021-44228\n");
        assertThat(repo.resolve(".witnyx.yml")).hasContent("version: 1\nnotAffected: []\n");
    }

    @Test
    void hostileValuesStayData() throws IOException {
        String id = "CVE-1: \"quoted\" # not a comment";
        String note = "line one\n" + Character.toString(0x202E) + "reversed";

        Map<String, Object> arguments = with("id", id);
        arguments.put("note", note);

        JsonNode result = client.call("propose_not_affected", arguments);

        assertThat(document(result).path("entry").path("id").asText()).isEqualTo(id);
        NotAffectedEntry entry = config().notAffected().getFirst();
        assertThat(entry.id()).isEqualTo(id);
        assertThat(entry.note()).isEqualTo(note);
        assertThat(Files.readString(repo.resolve(".witnyx.yml")).chars()).allMatch(c -> c < 0x80);
    }
}
