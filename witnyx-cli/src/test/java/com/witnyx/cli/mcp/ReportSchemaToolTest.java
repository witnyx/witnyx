package com.witnyx.cli.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.cli.FeedUrls;
import com.witnyx.cli.McpTestClient;
import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@Timeout(value = 2, unit = TimeUnit.MINUTES)
class ReportSchemaToolTest {

    @TempDir
    Path dir;

    private McpTestClient client;

    @BeforeEach
    void setUp() throws IOException {
        client = McpTestClient.start(new McpContext(dir.toRealPath(), dir.resolve("cache"), Duration.ofSeconds(120),
                FeedUrls.defaults(), Clock.systemUTC(), new ReportCache()));
        client.initialize("test-client");
    }

    @AfterEach
    void tearDown() {
        client.close();
    }

    /** The one text item of a successful result. */
    private static String text(JsonNode result) {
        assertThat(result.path("isError").asBoolean()).as(result.toString()).isFalse();
        assertThat(result.path("content")).hasSize(1);
        assertThat(result.path("content").get(0).path("type").asText()).isEqualTo("text");
        return result.path("content").get(0).path("text").asText();
    }

    /** The error of a tool error, after checking it against error-v1.json. */
    private static JsonNode error(JsonNode result) {
        assertThat(result.path("isError").asBoolean()).as(result.toString()).isTrue();
        JsonNode document = McpTestClient.document(result);
        SchemaAssert.assertValid(Schemas.resource("error"), document.toString());
        assertThat(document.path("schema").asText()).isEqualTo(ErrorReport.SCHEMA);
        return document.path("error");
    }

    /** It reads only bundled files: read-only, and closed-world, since it makes no network request. */
    @Test
    void theToolIsReadOnlyAndClosedWorld() {
        JsonNode tool = null;
        for (JsonNode candidate : client.listTools().path("tools")) {
            if (candidate.path("name").asText().equals("get_report_schema")) {
                tool = candidate;
            }
        }
        assertThat(tool).as("get_report_schema in tools/list").isNotNull();
        JsonNode annotations = tool.path("annotations");

        assertThat(annotations.path("readOnlyHint").isBoolean()).as(annotations.toString()).isTrue();
        assertThat(annotations.path("readOnlyHint").asBoolean()).isTrue();
        assertThat(annotations.path("openWorldHint").isBoolean()).as(annotations.toString()).isTrue();
        assertThat(annotations.path("openWorldHint").asBoolean()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"report", "error", "config", "init", "help", "upload", "diff", "vex"})
    void returnsEachSchemaExactlyAsBundled(String name) {
        JsonNode result = client.call("get_report_schema", Map.of("name", name));

        assertThat(text(result)).isEqualTo(Schemas.get(name));
    }

    @Test
    void reportIsTheDefault() {
        assertThat(text(client.call("get_report_schema", Map.of()))).isEqualTo(Schemas.get("report"));

        JsonNode withoutArguments = client.request("tools/call", Map.of("name", "get_report_schema"));

        assertThat(text(withoutArguments.path("result"))).isEqualTo(Schemas.get("report"));
    }

    @Test
    void theNameIgnoresSpacesAndLetterCaseAsTheCommandDoes() {
        assertThat(text(client.call("get_report_schema", Map.of("name", " Config ")))).isEqualTo(Schemas.get("config"));
    }

    @Test
    void anUnknownNameIsAToolErrorWithAnRlConfigDocument() {
        JsonNode error = error(client.call("get_report_schema", Map.of("name", "nope")));

        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("Unknown schema 'nope'.");
        assertThat(error.path("hint").asText())
                .isEqualTo("Use one of: report, error, config, init, help, upload, diff, vex.");
        assertThat(error.path("retryable").asBoolean()).isFalse();
    }

    @Test
    void aNameThatIsNotAStringIsRefused() {
        JsonNode error = error(client.call("get_report_schema", Map.of("name", 3)));

        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("name must be a string.");
    }

    @Test
    void anUnknownArgumentIsRefused() {
        Map<String, Object> arguments = new LinkedHashMap<>();
        arguments.put("name", "report");
        arguments.put("format", "json");

        JsonNode error = error(client.call("get_report_schema", arguments));

        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("get_report_schema has no argument 'format'.");
        assertThat(error.path("hint").asText())
                .isEqualTo("Its only argument is name. Use one of: report, error, config, init, help, upload, diff, "
                        + "vex.");
    }

    /** A bidi control in the argument comes back in the error message, as an escape on the wire. */
    @Test
    void outsideTextInAToolErrorReachesTheClientAsEscapes() {
        String name = "x" + (char) 0x202E + "y";

        JsonNode error = error(client.call("get_report_schema", Map.of("name", name)));

        assertThat(error.path("message").asText()).isEqualTo("Unknown schema '" + name + "'.");
        assertThat(client.lines()).allMatch(line -> line.chars().allMatch(c -> c >= 0x20 && c < 0x7F));
    }
}
