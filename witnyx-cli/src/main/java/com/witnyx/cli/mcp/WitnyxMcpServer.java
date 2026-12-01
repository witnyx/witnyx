package com.witnyx.cli.mcp;

import com.fasterxml.jackson.core.JsonFactoryBuilder;
import com.fasterxml.jackson.core.SerializableString;
import com.fasterxml.jackson.core.io.CharacterEscapes;
import com.fasterxml.jackson.core.json.JsonWriteFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.witnyx.cli.ErrorOutput;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.error.WitnyxException;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.json.schema.JsonSchemaValidator;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpServerTransportProvider;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The MCP server of {@code witnyx mcp} (spec §12.5), on the MCP Java SDK's synchronous API (Plan 5 rulings 1 to
 * 3 and 8).
 *
 * <ul>
 *   <li>Every message is written by {@link #jsonMapper()}, which writes ASCII only, as {@code JsonOutput.write(...,
 *       true)} does. A bidi control in a component name or a tool argument reaches the client as an escape.</li>
 *   <li>The schema validator accepts every value, so the SDK never looks for the networknt validator, which is not
 *       on the class path (ruling 3). Each tool checks its own arguments.</li>
 *   <li>A {@link WitnyxException} from a tool becomes a tool error holding the v1 error document; anything else
 *       a tool throws becomes WX-INTERNAL the same way. Neither becomes a JSON-RPC error.</li>
 * </ul>
 */
public final class WitnyxMcpServer {

    /** The server's name in the {@code initialize} result. */
    public static final String NAME = "witnyx";

    private static final McpJsonMapper JSON = new JacksonMcpJsonMapper(JsonMapper.builder(new JsonFactoryBuilder()
                    .enable(JsonWriteFeature.ESCAPE_NON_ASCII)
                    .characterEscapes(new AsciiEscapes())
                    .build())
            .build());

    private WitnyxMcpServer() {
    }

    /** The mapper of the server and of its stdio transport: plain Jackson, ASCII only on output. */
    public static McpJsonMapper jsonMapper() {
        return JSON;
    }

    /**
     * Builds the server with {@link McpTools#all} on {@code transport}, which starts serving at once. The caller
     * closes it.
     */
    public static McpSyncServer start(McpServerTransportProvider transport, McpContext context) {
        return start(transport, McpTools.all(context));
    }

    /** As {@link #start(McpServerTransportProvider, McpContext)}, with these tools. */
    static McpSyncServer start(McpServerTransportProvider transport, List<McpTool> tools) {
        List<McpServerFeatures.SyncToolSpecification> specifications = new ArrayList<>();
        for (McpTool tool : tools) {
            specifications.add(McpServerFeatures.SyncToolSpecification.builder()
                    .tool(tool.definition())
                    .callHandler((exchange, request) -> call(tool, exchange, request.arguments()))
                    .build());
        }
        return McpServer.sync(transport)
                .serverInfo(NAME, WitnyxVersion.get())
                .capabilities(McpSchema.ServerCapabilities.builder().tools(false).build())
                .jsonMapper(JSON)
                .jsonSchemaValidator(new AcceptEveryValue())
                .tools(specifications)
                .build();
    }

    /** One tool call, with every failure turned into a tool error (ruling 8). */
    static McpSchema.CallToolResult call(McpTool tool, McpSyncServerExchange exchange,
                                         Map<String, Object> arguments) {
        try {
            return tool.call(exchange, arguments == null ? Map.of() : arguments);
        } catch (WitnyxException e) {
            return ToolResults.error(e);
        } catch (Throwable e) {
            // Anything else, including a LinkageError (a class or reflection entry missing from the native image) and
            // any other Error: the SDK would otherwise turn it into a JSON-RPC error or drop the call.
            return ToolResults.error(ErrorOutput.internal(e));
        }
    }

    /** Ruling 3: every value is valid here, and each tool checks its own arguments. */
    private static final class AcceptEveryValue implements JsonSchemaValidator {

        @Override
        public ValidationResponse validate(Map<String, Object> schema, Object structuredContent) {
            return ValidationResponse.asValid(null);
        }
    }

    /** JSON's standard escapes plus DEL (0x7F), as {@code JsonOutput} writes standard output. */
    private static final class AsciiEscapes extends CharacterEscapes {

        private final int[] escapes;

        AsciiEscapes() {
            escapes = CharacterEscapes.standardAsciiEscapesForJSON(); // a copy, safe to change
            escapes[0x7F] = CharacterEscapes.ESCAPE_STANDARD;
        }

        @Override
        public int[] getEscapeCodesForAscii() {
            return escapes;
        }

        @Override
        public SerializableString getEscapeSequence(int ch) {
            return null; // only ESCAPE_STANDARD is used, so Jackson never asks for a custom sequence
        }
    }
}
