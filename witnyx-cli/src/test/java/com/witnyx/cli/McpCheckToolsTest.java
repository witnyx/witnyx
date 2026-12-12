package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.mcp.McpContext;
import com.witnyx.cli.mcp.ReportCache;
import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** check_sbom and explain_finding over JSON-RPC, against the stub feeds (Plan 5 rulings 7, 8 and 10). */
class McpCheckToolsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String LOG4SHELL = "CVE-2021-44228";
    private static final String OUTSIDE = " is outside the folder this MCP server was started for.";
    /** The law's three-letter abbreviation as a whole word, spelled in two parts so this file has no bare copy. */
    private static final String BARE_ABBREVIATION = "\\b" + "C" + "RA" + "\\b";

    @TempDir
    Path dir;

    /** The server's root: a folder inside the test's folder, by its real path, as mcp keeps it (ruling 12). */
    private Path root;
    private CliHarness cli;
    private FeedUrls feeds;
    private McpTestClient client;

    @BeforeEach
    void setUp() throws IOException {
        root = Files.createDirectories(dir.resolve("repo")).toRealPath();
        cli = new CliHarness(dir);
        URI base = cli.server().baseUri();
        feeds = FeedUrls.of(base, base.resolve("/kev.json"), base.resolve("/euvd.json"), base.resolve("/eol.json"));
        client = McpTestClient.start(new McpContext(root, cli.cacheDir(), Duration.ofSeconds(30), feeds,
                Clock.systemUTC(), new ReportCache()));
    }

    @AfterEach
    void tearDown() {
        client.close();
        cli.close();
    }

    private Path sbom() {
        return TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", root, "bom.json");
    }

    /** A file beside the server's root that no tool may read, nor echo in an error. */
    private Path secret() throws IOException {
        return Files.writeString(dir.resolve("secret.json"), "s3cr3t-token");
    }

    /** The one text item of a tool result, which holds JSON. */
    private static String text(JsonNode result) {
        assertThat(result.path("content")).hasSize(1);
        assertThat(result.path("content").path(0).path("type").asText()).isEqualTo("text");
        return result.path("content").path(0).path("text").asText();
    }

    /** A successful result's JSON document. */
    private static JsonNode document(JsonNode result) throws IOException {
        assertThat(result.path("isError").asBoolean()).as("isError").isFalse();
        return MAPPER.readTree(text(result));
    }

    /** A tool error's v1 error document, after checking it against its schema. */
    private static JsonNode error(JsonNode result) throws IOException {
        assertThat(result.path("isError").asBoolean()).as("isError").isTrue();
        String json = text(result);
        SchemaAssert.assertValid(Schemas.resource("error"), json);
        return MAPPER.readTree(json).path("error");
    }

    /** The OSV batch queries the stub has seen. */
    private long osvQueries() {
        return cli.server().requests().stream().filter(r -> r.path().equals("/v1/querybatch")).count();
    }

    private static Map<String, Object> arguments(Object... namesAndValues) {
        Map<String, Object> arguments = new LinkedHashMap<>();
        for (int i = 0; i < namesAndValues.length; i += 2) {
            arguments.put((String) namesAndValues[i], namesAndValues[i + 1]);
        }
        return arguments;
    }

    @Test
    void bothToolsAreListedWithClosedSchemas() {
        client.initialize("test-client");

        JsonNode tools = client.listTools().path("tools");

        JsonNode check = null;
        JsonNode explain = null;
        for (JsonNode tool : tools) {
            if (tool.path("name").asText().equals("check_sbom")) {
                check = tool;
            } else if (tool.path("name").asText().equals("explain_finding")) {
                explain = tool;
            }
        }
        assertThat(check).isNotNull();
        assertThat(explain).isNotNull();
        assertThat(check.path("inputSchema").path("additionalProperties").asBoolean(true)).isFalse();
        assertThat(check.path("inputSchema").path("properties").properties()).extracting(Map.Entry::getKey)
                .containsExactly("sbom", "repoDir", "failOn", "offline", "timeoutSeconds");
        assertThat(explain.path("inputSchema").path("additionalProperties").asBoolean(true)).isFalse();
        assertThat(explain.path("inputSchema").path("required")).extracting(JsonNode::asText).containsExactly("id");
        assertThat(check.path("description").asText() + explain.path("description").asText())
                .doesNotContainPattern(BARE_ABBREVIATION)
                .doesNotContainIgnoringCase("complian");
    }

    @Test
    void checkSbomReturnsTheReportWithItsExploitedFindingAndTheAgentNotes() throws IOException {
        Path sbom = sbom();
        client.initialize("test-client");

        JsonNode result = client.call("check_sbom", arguments("sbom", "bom.json"));

        String json = text(result);
        assertThat(json.chars()).allMatch(c -> c < 0x80);
        SchemaAssert.assertValid(Schemas.resource("report"), json);
        JsonNode report = document(result);
        assertThat(report.path("sbom").path("path").asText()).isEqualTo(sbom.toString());
        assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
        assertThat(report.path("findings"))
                .anyMatch(f -> f.path("kind").asText().equals("exploited") && f.path("id").asText().equals(LOG4SHELL));
        assertThat(report.path("agentNotes")).extracting(JsonNode::asText)
                .containsExactlyElementsOf(AgentNotes.STANDARD);
        assertThat(report.path("regulatoryNote").path("text").asText()).isEqualTo(RegulatoryNote.TEXT);
        assertThat(report.path("caller").path("type").asText()).isEqualTo("agent");
        assertThat(report.path("caller").path("name").asText()).isEqualTo("test-client");
        assertThat(report.path("caller").path("detectedBy").asText()).isEqualTo("mcp");
    }

    @Test
    void aClientNameThatIsNotPlainIsLeftOut() throws IOException {
        sbom();
        client.initialize("evil" + (char) 0x202E + "txt" + (char) 0x0A + "::error::forged");

        JsonNode report = document(client.call("check_sbom", arguments("sbom", "bom.json")));

        assertThat(report.path("caller").path("type").asText()).isEqualTo("agent");
        assertThat(report.path("caller").has("name")).isFalse();
        assertThat(report.path("caller").path("detectedBy").asText()).isEqualTo("mcp");
        assertThat(report.path("agentNotes")).hasSize(AgentNotes.STANDARD.size());
    }

    @Test
    void withoutAnSbomDiscoveryRunsInTheRepoDir() throws IOException {
        Path app = Files.createDirectories(root.resolve("app"));
        Path found = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", app, "bom.json");
        client.initialize("test-client");

        JsonNode report = document(client.call("check_sbom", arguments("repoDir", "app")));

        assertThat(report.path("sbom").path("path").asText()).isEqualTo(found.toString());
        assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
    }

    @Test
    void aCheckThatCannotRunIsAToolErrorWithTheErrorDocument() throws IOException {
        client.initialize("test-client");

        JsonNode missing = error(client.call("check_sbom", arguments("sbom", "missing.json")));
        JsonNode none = error(client.call("check_sbom", Map.of()));

        assertThat(missing.path("code").asText()).isEqualTo("WX-SBOM-NOT-FOUND");
        assertThat(missing.path("message").asText()).isEqualTo("SBOM file not found: " + root.resolve("missing.json"));
        assertThat(none.path("code").asText()).isEqualTo("WX-SBOM-NOT-FOUND");
        assertThat(none.path("message").asText()).startsWith("No SBOM found in " + root + ".");
        assertThat(cli.server().requests()).isEmpty();
    }

    /** The report names the config's security.txt URL, so one that could carry a token is refused, unshown. */
    @Test
    void aConfigSecurityTxtUrlThatCouldCarryATokenIsAToolErrorThatDoesNotShowIt() throws IOException {
        sbom();
        Files.writeString(root.resolve(".witnyx.yml"),
                "version: 1\nsecurityTxtUrl: https://example.com/.well-known/security.txt?token=s3cr3t\n");
        client.initialize("test-client");

        JsonNode result = client.call("check_sbom", Map.of());
        JsonNode error = error(result);

        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo(root.resolve(".witnyx.yml") + ": securityTxtUrl: must "
                + "not contain a user name, password, query or fragment (the URL is written into every report).");
        assertThat(text(result)).doesNotContain("s3cr3t");
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void unknownAndInvalidArgumentsAreToolErrors() throws IOException {
        sbom();
        client.initialize("test-client");
        Map<Map<String, Object>, String> cases = new LinkedHashMap<>();
        cases.put(arguments("color", "red"), "check_sbom has no argument color.");
        cases.put(arguments("sbom", 5), "sbom must be a string.");
        cases.put(arguments("sbom", " "), "sbom is empty.");
        cases.put(arguments("repoDir", "missing"), "repoDir is not a directory: " + root.resolve("missing") + ".");
        cases.put(arguments("failOn", "sometimes"), "Unknown value 'sometimes' in failOn.");
        cases.put(arguments("offline", "yes"), "offline must be true or false.");
        String timeout = "timeoutSeconds must be a whole number of seconds from 1 to 600.";
        cases.put(arguments("timeoutSeconds", 0), timeout);
        cases.put(arguments("timeoutSeconds", 1.5), timeout);
        cases.put(arguments("timeoutSeconds", 601), timeout); // audit 2026-12-02: an agent cannot hold the server
        cases.put(arguments("timeoutSeconds", Integer.MAX_VALUE), timeout);
        cases.put(arguments("timeoutSeconds", 10_000_000_000L), timeout);
        cases.put(arguments("timeoutSeconds", -120), timeout);
        cases.put(arguments("timeoutSeconds", 600.5), timeout);
        cases.put(arguments("timeoutSeconds", "120"), timeout);

        for (Map.Entry<Map<String, Object>, String> c : cases.entrySet()) {
            JsonNode error = error(client.call("check_sbom", c.getKey()));

            assertThat(error.path("code").asText()).as("%s", c.getKey()).isEqualTo("WX-CONFIG");
            assertThat(error.path("message").asText()).as("%s", c.getKey()).isEqualTo(c.getValue());
        }
        JsonNode noId = error(client.call("explain_finding", Map.of()));
        JsonNode extra = error(client.call("explain_finding", arguments("id", LOG4SHELL, "verbose", true)));
        JsonNode numericId = error(client.call("explain_finding", arguments("id", 7)));

        assertThat(noId.path("message").asText()).isEqualTo("explain_finding needs id.");
        assertThat(extra.path("message").asText()).isEqualTo("explain_finding has no argument verbose.");
        assertThat(extra.path("hint").asText()).isEqualTo("Its arguments are id, sbom and repoDir.");
        assertThat(numericId.path("message").asText()).isEqualTo("id must be a string.");
        assertThat(cli.server().requests()).isEmpty();
    }

    /**
     * Issue #9: timeoutSeconds takes any JSON integer from 1 to 600. JSON Schema counts 120.0 and 1.2E+2 as integers,
     * and a client may write them so.
     */
    @Test
    void timeoutSecondsIsAnyJsonIntegerFromOneTo600() throws IOException {
        sbom();
        client.initialize("test-client");

        for (Object seconds : List.of(1, 600, 120L, 120.0, new BigDecimal("1.2E+2"))) {
            JsonNode result = client.call("check_sbom", arguments("sbom", "bom.json", "offline", true,
                    "timeoutSeconds", seconds));

            assertThat(result.path("isError").asBoolean()).as("timeoutSeconds %s: %s", seconds, result).isFalse();
        }
    }

    /**
     * Issue #9: for a tool, - is a file name, not standard input. No hint offers it; each names the sbom argument,
     * and the not-found hint still says how to make an SBOM.
     */
    @Test
    void aToolsHintsNameTheSbomArgumentAndNeverStandardInput() throws IOException {
        client.initialize("test-client");
        String inTheArgument = " in the sbom argument, relative to the folder the server was started for.";

        JsonNode checkNone = error(client.call("check_sbom", Map.of()));
        JsonNode explainNone = error(client.call("explain_finding", arguments("id", LOG4SHELL)));
        Path folder = Files.createDirectories(root.resolve("folder.cdx.json"));
        JsonNode notRead = error(client.call("check_sbom", arguments("sbom", "folder.cdx.json")));
        Files.delete(folder);
        Files.writeString(root.resolve("app.cdx.json"), "{}");
        Files.writeString(root.resolve("lib.cdx.json"), "{}");
        JsonNode several = error(client.call("check_sbom", Map.of()));

        assertThat(checkNone.path("code").asText()).isEqualTo("WX-SBOM-NOT-FOUND");
        assertThat(checkNone.path("hint").asText())
                .isEqualTo("Give the SBOM's path" + inTheArgument + " " + SbomLoader.GENERATE_HINT);
        assertThat(explainNone.path("hint").asText()).isEqualTo(checkNone.path("hint").asText());
        assertThat(notRead.path("message").asText()).isEqualTo(folder + " is not a regular file, so it was not read.");
        assertThat(notRead.path("hint").asText()).isEqualTo("An MCP tool reads an SBOM only when it is a regular "
                + "file inside the repository. Give the path of one in the sbom argument.");
        assertThat(several.path("code").asText()).isEqualTo("WX-SBOM-AMBIGUOUS");
        assertThat(several.path("hint").asText()).isEqualTo("Give the path of the SBOM to check" + inTheArgument);
        assertThat(List.of(checkNone, explainNone, notRead, several)).extracting(e -> e.path("hint").asText())
                .allSatisfy(hint -> assertThat(hint).doesNotContain("standard input").doesNotContain(" - "));
        assertThat(cli.server().requests()).isEmpty();
    }

    /** Issue #9: a finding without a component, such as a missing SECURITY.md, gets its next actions too. */
    @Test
    void explainFindingGivesTheNextActionsOfAFindingWithoutAComponent() throws IOException {
        sbom();
        client.initialize("test-client");

        JsonNode explained = document(client.call("explain_finding", arguments("id", "disclosure:security-md")));

        assertThat(explained.path("findings")).hasSize(1);
        assertThat(explained.path("findings").path(0).path("nextActions")).extracting(JsonNode::asText)
                .containsExactly("Add SECURITY.md with a security contact (email address or URL); witnyx init "
                        + "creates a template");
    }

    @Test
    void explainFindingUsesTheCachedReport() throws IOException {
        sbom();
        client.initialize("test-client");
        document(client.call("check_sbom", arguments("sbom", "bom.json")));
        assertThat(osvQueries()).isEqualTo(1);

        JsonNode explained = document(client.call("explain_finding", arguments("id", "cve-2021-44228",
                "sbom", "./bom.json")));

        assertThat(osvQueries()).as("no second OSV request").isEqualTo(1);
        assertThat(explained.path("id").asText()).isEqualTo("cve-2021-44228");
        JsonNode item = explained.path("findings").path(0);
        assertThat(item.path("finding").path("id").asText()).isEqualTo(LOG4SHELL);
        assertThat(item.path("finding").path("kind").asText()).isEqualTo("exploited");
        assertThat(item.path("explanation").asText()).contains("Known Exploited Vulnerabilities");
        assertThat(item.path("fix")).isEqualTo(item.path("finding").path("fix"));
        assertThat(item.path("docsUrl").asText()).isEqualTo("https://docs.witnyx.dev/findings/exploited");
        String component = item.path("finding").path("component").path("name").asText();
        assertThat(item.path("nextActions")).isNotEmpty()
                .allMatch(action -> action.asText().contains(" " + component + " "));
        assertThat(explained.path("regulatoryNote").path("text").asText()).isEqualTo(RegulatoryNote.TEXT);
        assertThat(explained.path("agentNotes")).extracting(JsonNode::asText)
                .containsExactlyElementsOf(AgentNotes.STANDARD);
    }

    @Test
    void checkSbomComparesWithTheSupportPeriodTheConfigDeclaresAndExplainsTheMarker() throws IOException {
        // Plan X6, decision 8: no tool argument sets the date; it comes from .witnyx.yml, which a person writes.
        // spring-core 7.0.1: Spring Framework 7.0 ends on 2027-07-31 in the sample, before 2031-12.
        Files.writeString(root.resolve("bom.json"), TestResources.text("/sboms/cyclonedx-eol.json")
                .replace("6.0.23", "7.0.1"));
        Files.writeString(root.resolve(".witnyx.yml"), "version: 1\nproduct:\n  supportUntil: 2031-12\n");
        client.initialize("test-client");

        JsonNode result = client.call("check_sbom", arguments("sbom", "bom.json"));

        SchemaAssert.assertValid(Schemas.resource("report"), text(result));
        JsonNode report = document(result);
        assertThat(report.path("supportPeriod").toString())
                .isEqualTo("{\"until\":\"2031-12\",\"compared\":1,\"endBefore\":1}");
        JsonNode explained = document(client.call("explain_finding", arguments("id", "eol:spring-framework@7.0",
                "sbom", "bom.json")));
        JsonNode item = explained.path("findings").path(0);
        assertThat(item.path("finding").path("details").path("beforeSupportPeriodEnd").asText()).isEqualTo("2031-12");
        assertThat(item.path("explanation").asText()).contains("before the end of the product's support period")
                .contains("do not set or change it");
    }

    @Test
    void explainFindingRunsTheCheckWhenNothingIsCachedAndKeepsItsReport() throws IOException {
        sbom();
        client.initialize("test-client");

        JsonNode first = document(client.call("explain_finding", arguments("id", LOG4SHELL)));
        JsonNode second = document(client.call("explain_finding", arguments("id", LOG4SHELL)));

        assertThat(first.path("findings").path(0).path("finding").path("id").asText()).isEqualTo(LOG4SHELL);
        assertThat(second).isEqualTo(first);
        assertThat(osvQueries()).isEqualTo(1);
    }

    /**
     * Audit 2026-12-02: the kept report is used only while the SBOM and .witnyx.yml are as they were when it was
     * checked; after either changes, explain_finding checks again.
     */
    @Test
    void explainFindingChecksAgainWhenTheSbomOrTheConfigChanged() throws IOException {
        Path sbom = sbom();
        client.initialize("test-client");
        document(client.call("check_sbom", Map.of()));

        Files.writeString(sbom, Files.readString(sbom) + "\n");
        document(client.call("explain_finding", arguments("id", LOG4SHELL)));
        assertThat(osvQueries()).as("after the SBOM changed").isEqualTo(2);

        Files.writeString(root.resolve(".witnyx.yml"), "version: 1\n");
        document(client.call("explain_finding", arguments("id", LOG4SHELL)));
        assertThat(osvQueries()).as("after .witnyx.yml appeared").isEqualTo(3);

        document(client.call("explain_finding", arguments("id", LOG4SHELL)));
        assertThat(osvQueries()).as("nothing changed").isEqualTo(3);
    }

    @Test
    void aNewCheckReplacesTheCachedReport() throws IOException {
        sbom();
        // The stub answers Log4Shell once, then no vulnerability at all.
        cli.server().on("POST", "/v1/querybatch", 200, "{\"results\":[{},{}]}");
        client.initialize("test-client");

        JsonNode first = document(client.call("check_sbom", Map.of()));
        JsonNode second = document(client.call("check_sbom", Map.of()));
        JsonNode error = error(client.call("explain_finding", arguments("id", LOG4SHELL)));

        assertThat(first.path("result").path("exitCode").asInt()).isEqualTo(1);
        assertThat(second.path("result").path("exitCode").asInt()).isZero();
        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(osvQueries()).isEqualTo(2);
    }

    /**
     * propose_not_affected forgets a folder's reports after it writes .witnyx.yml. A check that overlaps it read
     * the old file, so its report must not be kept afterwards, or explain_finding would show the proposed finding as
     * still active. Here the check's clock does the forgetting, which puts it inside the check, after the file was
     * read.
     */
    @Test
    void aReportFromACheckThatOverlappedAProposalIsNotKept() throws IOException {
        sbom();
        ReportCache cache = new ReportCache();
        Clock proposing = new Clock() {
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
                cache.forgetRepository(root);
                return Instant.now();
            }
        };
        try (McpTestClient racing = McpTestClient.start(new McpContext(root, cli.cacheDir(), Duration.ofSeconds(30),
                feeds, proposing, cache))) {
            racing.initialize("test-client");

            JsonNode report = document(racing.call("check_sbom", arguments("sbom", "bom.json")));

            assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
            assertThat(cache.get(root.resolve("bom.json"), root)).isEmpty();
        }
    }

    @Test
    void anUnknownIdIsAToolError() throws IOException {
        Path sbom = sbom();
        client.initialize("test-client");
        document(client.call("check_sbom", Map.of()));

        JsonNode error = error(client.call("explain_finding", arguments("id", "CVE-0000-0000")));

        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText())
                .isEqualTo("No finding has the id CVE-0000-0000 in the report on " + sbom + ".");
        assertThat(error.path("hint").asText()).isEqualTo("Use the id of a finding in the check_sbom report.");
        assertThat(osvQueries()).isEqualTo(1);
    }

    @Test
    void noToolAnswerClaimsCompliance() throws IOException {
        sbom();
        client.initialize("test-client");

        String check = text(client.call("check_sbom", Map.of()));
        String explain = text(client.call("explain_finding", arguments("id", LOG4SHELL)));

        for (String answer : List.of(check, explain)) {
            assertThat(answer).doesNotContainIgnoringCase("compliant").doesNotContainPattern(BARE_ABBREVIATION);
        }
    }

    @Test
    void aPathOutsideTheRootIsRefusedBeforeAnythingIsRead() throws IOException {
        Path secret = secret();
        sbom();
        client.initialize("test-client");
        Map<Map<String, Object>, String> cases = new LinkedHashMap<>();
        cases.put(arguments("sbom", secret.toString()), "sbom");
        cases.put(arguments("sbom", "../secret.json"), "sbom");
        cases.put(arguments("sbom", "../missing/bom.json"), "sbom");
        cases.put(arguments("repoDir", ".."), "repoDir");
        cases.put(arguments("repoDir", dir.toString()), "repoDir");

        for (Map.Entry<Map<String, Object>, String> c : cases.entrySet()) {
            JsonNode result = client.call("check_sbom", c.getKey());

            assertThat(text(result)).as("%s", c.getKey()).doesNotContain("s3cr3t");
            JsonNode error = error(result);
            assertThat(error.path("code").asText()).as("%s", c.getKey()).isEqualTo("WX-CONFIG");
            assertThat(error.path("message").asText()).as("%s", c.getKey()).isEqualTo(c.getValue() + OUTSIDE);
        }
        JsonNode explained = client.call("explain_finding", arguments("id", LOG4SHELL, "sbom", "../secret.json"));
        assertThat(text(explained)).doesNotContain("s3cr3t");
        assertThat(error(explained).path("message").asText()).isEqualTo("sbom" + OUTSIDE);
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void aLinkInsideTheRootThatLeadsOutsideIsRefused() throws IOException {
        Path secret = secret();
        try {
            Files.createSymbolicLink(root.resolve("bom.json"), secret);
            Files.createSymbolicLink(root.resolve("elsewhere"), dir);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
        client.initialize("test-client");

        JsonNode file = client.call("check_sbom", arguments("sbom", "bom.json"));
        JsonNode parent = client.call("check_sbom", arguments("sbom", "elsewhere/secret.json"));
        JsonNode folder = client.call("check_sbom", arguments("repoDir", "elsewhere"));
        JsonNode explained = client.call("explain_finding",
                arguments("id", LOG4SHELL, "sbom", "elsewhere/secret.json"));

        assertThat(text(file) + text(parent) + text(folder) + text(explained)).doesNotContain("s3cr3t");
        assertThat(error(file).path("message").asText()).isEqualTo("sbom" + OUTSIDE);
        assertThat(error(parent).path("message").asText()).isEqualTo("sbom" + OUTSIDE);
        assertThat(error(folder).path("message").asText()).isEqualTo("repoDir" + OUTSIDE);
        assertThat(error(explained).path("message").asText()).isEqualTo("sbom" + OUTSIDE);
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void dotDotAfterAMissingNameCannotReachBehindALinkOutsideTheRoot() throws IOException {
        Path outside = Files.createDirectories(dir.resolve("outside"));
        Files.writeString(outside.resolve("bom.json"), "s3cr3t-token");
        try {
            Files.createSymbolicLink(root.resolve("elsewhere"), outside);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
        client.initialize("test-client");

        JsonNode check = client.call("check_sbom", arguments("repoDir", "missing/../elsewhere", "offline", true));
        JsonNode explained = client.call("explain_finding",
                arguments("id", LOG4SHELL, "repoDir", "missing/../elsewhere"));

        assertThat(text(check)).doesNotContain("s3cr3t");
        assertThat(error(check).path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error(check).path("message").asText()).isEqualTo("repoDir" + OUTSIDE);
        assertThat(error(explained).path("message").asText()).isEqualTo("repoDir" + OUTSIDE);
        assertThat(text(explained)).doesNotContain("s3cr3t");
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void anAbsolutePathInsideTheRootIsChecked() throws IOException {
        Path sbom = sbom();
        client.initialize("test-client");

        // dir may be reached through a link, such as /var on macOS: the real path decides.
        JsonNode report = document(client.call("check_sbom", arguments(
                "sbom", dir.resolve("repo/bom.json").toString(), "repoDir", dir.resolve("repo").toString())));

        assertThat(report.path("sbom").path("path").asText()).isEqualTo(sbom.toString());
        assertThat(report.path("result").path("exitCode").asInt()).isEqualTo(1);
    }

    @Test
    void theSbomMustLieInsideRepoDir() throws IOException {
        sbom();
        Files.createDirectories(root.resolve("app"));
        client.initialize("test-client");

        JsonNode error = error(client.call("check_sbom", arguments("repoDir", "app", "sbom", "bom.json")));

        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("sbom is outside repoDir.");
        assertThat(cli.server().requests()).isEmpty();
    }
}
