package com.witnyx.cli.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.FeedUrls;
import com.witnyx.cli.McpTestClient;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.ServiceConfigurationError;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

@Timeout(value = 2, unit = TimeUnit.MINUTES)
class WitnyxMcpServerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** The law's three-letter abbreviation as a whole word, spelled in two parts so this file has no bare copy. */
    private static final Pattern BARE_ABBREVIATION = Pattern.compile("\\b" + "C" + "RA" + "\\b");

    @TempDir
    Path dir;

    /** A context as McpCommand builds it: the root is a real path (ruling 12; @TempDir is below a link on macOS). */
    private McpContext context() throws IOException {
        return new McpContext(dir.toRealPath(), dir.resolve("cache"), Duration.ofSeconds(120), FeedUrls.defaults(),
                Clock.systemUTC(), new ReportCache());
    }

    /** Every character printable ASCII: no control character, no DEL, nothing above 0x7E. */
    private static boolean printableAscii(String line) {
        return line.chars().allMatch(c -> c >= 0x20 && c < 0x7F);
    }

    @Test
    void initializeReturnsTheServerInfoAndTheProtocolVersion() throws Exception {
        try (McpTestClient client = McpTestClient.start(context())) {
            JsonNode result = client.initialize("test-client");

            assertThat(result.path("protocolVersion").asText()).isEqualTo("2025-11-25");
            assertThat(result.path("serverInfo").path("name").asText()).isEqualTo("witnyx");
            assertThat(result.path("serverInfo").path("version").asText()).isEqualTo(WitnyxVersion.get());
            assertThat(result.path("capabilities").has("tools")).isTrue();
        }
    }

    @Test
    void toolsListShowsGetReportSchemaWithAClosedInputSchema() throws Exception {
        try (McpTestClient client = McpTestClient.start(context())) {
            client.initialize("test-client");

            JsonNode tools = client.listTools().path("tools");

            JsonNode schemaTool = null;
            for (JsonNode tool : tools) {
                if (tool.path("name").asText().equals("get_report_schema")) {
                    schemaTool = tool;
                }
            }
            assertThat(schemaTool).as("get_report_schema in " + tools).isNotNull();
            JsonNode input = schemaTool.path("inputSchema");
            assertThat(input.path("type").asText()).isEqualTo("object");
            assertThat(input.path("additionalProperties").isBoolean()).isTrue();
            assertThat(input.path("additionalProperties").asBoolean()).isFalse();
            List<String> properties = new ArrayList<>();
            input.path("properties").fieldNames().forEachRemaining(properties::add);
            assertThat(properties).containsExactly("name");
            List<String> names = new ArrayList<>();
            input.path("properties").path("name").path("enum").forEach(name -> names.add(name.asText()));
            assertThat(names).containsExactlyElementsOf(Schemas.NAMES);
            assertThat(input.path("properties").path("name").path("default").asText()).isEqualTo("report");
        }
    }

    /** Ruling 8 and the naming rule, for every tool that any task adds. */
    @Test
    void everyToolHasAClosedInputSchemaAndADescriptionWithoutTheBareAbbreviation() throws Exception {
        try (McpTestClient client = McpTestClient.start(context())) {
            client.initialize("test-client");

            JsonNode tools = client.listTools().path("tools");

            assertThat(tools.size()).isEqualTo(McpTools.all(context()).size());
            for (JsonNode tool : tools) {
                String name = tool.path("name").asText();
                assertThat(tool.path("inputSchema").path("type").asText()).as(name).isEqualTo("object");
                assertThat(tool.path("inputSchema").path("additionalProperties").isBoolean()).as(name).isTrue();
                assertThat(tool.path("inputSchema").path("additionalProperties").asBoolean()).as(name).isFalse();
                assertThat(tool.path("description").asText()).as(name).isNotBlank();
                assertThat(BARE_ABBREVIATION.matcher(tool.toString()).find()).as(name).isFalse();
            }
        }
    }

    @Test
    void aToolThatThrowsGivesAnInternalToolErrorNotAProtocolError() throws Exception {
        McpTool broken = new McpTool() {
            @Override
            public McpSchema.Tool definition() {
                return McpSchema.Tool.builder("broken", Map.of("type", "object", "additionalProperties", false))
                        .description("Always fails.")
                        .build();
            }

            @Override
            public McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments) {
                throw new IllegalStateException("boom");
            }
        };
        try (McpTestClient client = McpTestClient.start(transport -> WitnyxMcpServer.start(transport,
                List.of(broken)))) {
            client.initialize("test-client");

            JsonNode result = client.call("broken", Map.of());

            assertThat(result.path("isError").asBoolean()).isTrue();
            JsonNode document = McpTestClient.document(result);
            SchemaAssert.assertValid(Schemas.resource("error"), document.toString());
            assertThat(document.path("error").path("code").asText()).isEqualTo("WX-INTERNAL");
            assertThat(document.path("error").path("message").asText())
                    .isEqualTo("java.lang.IllegalStateException: boom");
        }
    }

    @Test
    void aToolThatThrowsANonFatalErrorGivesAnInternalToolError() throws Exception {
        McpTool broken = new McpTool() {
            @Override
            public McpSchema.Tool definition() {
                return McpSchema.Tool.builder("broken", Map.of("type", "object", "additionalProperties", false))
                        .description("Always fails with an Error.")
                        .build();
            }

            @Override
            public McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments) {
                throw new ServiceConfigurationError("no provider");
            }
        };
        try (McpTestClient client = McpTestClient.start(transport -> WitnyxMcpServer.start(transport,
                List.of(broken)))) {
            client.initialize("test-client");

            JsonNode result = client.call("broken", Map.of());

            assertThat(result.path("isError").asBoolean()).isTrue();
            JsonNode document = McpTestClient.document(result);
            SchemaAssert.assertValid(Schemas.resource("error"), document.toString());
            assertThat(document.path("error").path("code").asText()).isEqualTo("WX-INTERNAL");
        }
    }

    /**
     * The server advertises logging whatever the builder says, so a client may set its level. The native binary
     * needs the reflection entries that this request records.
     */
    @Test
    void loggingSetLevelIsAnsweredWithAnEmptyResult() throws Exception {
        try (McpTestClient client = McpTestClient.start(context())) {
            client.initialize("test-client");

            JsonNode response = client.request("logging/setLevel", Map.of("level", "info"));

            assertThat(response.has("error")).as(response.toString()).isFalse();
            assertThat(response.path("result").isObject()).isTrue();
            assertThat(response.path("result").size()).isZero();
        }
    }

    /**
     * A client that changes its roots: on {@code notifications/roots/list_changed} the SDK asks the client for
     * {@code roots/list}. The answer must not end the session, so a tool call after it is still answered. The native
     * binary needs the reflection entries for the answer's records (ListRootsResult, Root).
     */
    @Test
    void aRootsListChangedNotificationIsAnsweredAndTheSessionGoesOn() throws Exception {
        List<JsonNode> asked = new ArrayList<>();
        try (McpTestClient client = McpTestClient.start(context())) {
            client.onRequest("roots/list", params -> {
                asked.add(params);
                return Map.of("roots", List.of(Map.of("uri", "file:///tmp", "name", "tmp")));
            });
            client.initialize("test-client");
            client.notify("notifications/roots/list_changed");

            JsonNode first = client.call("get_report_schema", Map.of("name", "error"));
            JsonNode afterTheAnswer = client.call("get_report_schema", Map.of());

            assertThat(asked).hasSize(1);
            assertThat(first.path("isError").asBoolean()).isFalse();
            assertThat(first.path("content").get(0).path("text").asText()).isEqualTo(Schemas.get("error"));
            assertThat(afterTheAnswer.path("isError").asBoolean()).isFalse();
            assertThat(afterTheAnswer.path("content").get(0).path("text").asText()).isEqualTo(Schemas.get("report"));
            assertThat(client.lines()).anyMatch(line -> line.contains("\"method\":\"roots/list\""));
        }
    }

    /**
     * An unknown tool is the SDK's JSON-RPC error, which echoes the name. The mapper still writes it as escapes, so
     * the line stays printable ASCII and the client reads back the same characters.
     */
    @Test
    void outsideTextInAProtocolErrorReachesTheClientAsEscapes() throws Exception {
        String name = "no_such_tool" + (char) 0x202E + "x" + (char) 0x7F + Character.toString(0x1F600);
        try (McpTestClient client = McpTestClient.start(context())) {
            client.initialize("test-client");

            JsonNode response = client.request("tools/call", Map.of("name", name, "arguments", Map.of()));

            assertThat(response.path("error").path("code").asInt()).isEqualTo(-32602);
            assertThat(response.path("error").path("data").asText()).isEqualTo("Tool not found: " + name);
            assertThat(client.lines()).allMatch(WitnyxMcpServerTest::printableAscii);
        }
    }

    /**
     * Global Constraints: standard output carries JSON-RPC only. Every line the server wrote is one JSON-RPC
     * message in printable ASCII, and nothing reached System.out during the session.
     */
    @Test
    void theServerWritesOnlyJsonRpcLinesAndNothingToSystemOut() throws Exception {
        PrintStream original = System.out;
        ByteArrayOutputStream stray = new ByteArrayOutputStream();
        System.setOut(new PrintStream(stray, true, StandardCharsets.UTF_8));
        List<String> lines;
        try (McpTestClient client = McpTestClient.start(context())) {
            client.initialize("test-client");
            client.listTools();
            client.call("get_report_schema", Map.of("name", "error"));
            client.call("get_report_schema", Map.of("name", "nope"));
            client.request("tools/call", Map.of("name", "no_such_tool"));
            lines = client.lines();
        } finally {
            System.setOut(original);
        }

        assertThat(stray.toString(StandardCharsets.UTF_8)).isEmpty();
        assertThat(lines).hasSize(5);
        for (String line : lines) {
            assertThat(printableAscii(line)).as(line).isTrue();
            JsonNode message = MAPPER.readTree(line);
            assertThat(message.path("jsonrpc").asText()).as(line).isEqualTo("2.0");
            assertThat(message.has("result") || message.has("error")).as(line).isTrue();
        }
    }
}
