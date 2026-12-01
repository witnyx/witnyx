package com.witnyx.cli.mcp;

import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.Map;

/**
 * One tool of {@code witnyx mcp} (Plan 5, interface 2).
 *
 * <p>The server's schema validator accepts every value (ruling 3), so a tool checks each argument itself. It reports
 * a bad one by throwing an WX-CONFIG {@link com.witnyx.core.error.WitnyxException}, and the server turns
 * that into a tool error with the v1 error document (ruling 8).
 */
interface McpTool {

    /** The name, description and closed input schema that {@code tools/list} shows. */
    McpSchema.Tool definition();

    /**
     * Runs the tool.
     *
     * @param arguments the arguments as the client sent them; empty, never null, when it sent none
     */
    McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments);
}
