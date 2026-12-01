package com.witnyx.cli.mcp;

import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.List;

/**
 * The results of every tool (Plan 5 ruling 8): one text content item holding one JSON document, and no structured
 * content. The JSON is what {@code JsonOutput.write(document, true)} prints on standard output, ASCII only.
 */
final class ToolResults {

    private ToolResults() {
    }

    /** {@code document} as ASCII JSON, {@code isError: false}. */
    static McpSchema.CallToolResult json(Object document) {
        return jsonText(JsonOutput.write(document, true), false);
    }

    /** The v1 error document of {@code e}, {@code isError: true}. */
    static McpSchema.CallToolResult error(WitnyxException e) {
        return jsonText(JsonOutput.write(ErrorReport.of(e), true), true);
    }

    /** {@code json}, a document that is already JSON text, such as a bundled schema, {@code isError: false}. */
    static McpSchema.CallToolResult jsonText(String json) {
        return jsonText(json, false);
    }

    private static McpSchema.CallToolResult jsonText(String json, boolean error) {
        return McpSchema.CallToolResult.builder()
                .content(List.of(McpSchema.TextContent.builder(json).build()))
                .isError(error)
                .build();
    }
}
