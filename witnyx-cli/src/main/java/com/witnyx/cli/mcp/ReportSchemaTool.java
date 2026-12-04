package com.witnyx.cli.mcp;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Schemas;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.Locale;
import java.util.Map;

/**
 * {@code get_report_schema} (spec §12.5; Plan 5 ruling 8): a bundled JSON Schema, exactly as
 * {@code witnyx schema NAME} prints it. Its one argument, {@code name}, is one of {@link Schemas#NAMES} and
 * defaults to {@code report}. Like the command, it ignores spaces around the name and its letter case.
 */
final class ReportSchemaTool implements McpTool {

    static final String NAME = "get_report_schema";

    static final String NAME_HINT = "Use one of: " + String.join(", ", Schemas.NAMES) + ".";

    private static final String INPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "name": {
                  "type": "string",
                  "enum": ["report", "error", "config", "init", "help", "upload", "diff", "vex"],
                  "default": "report",
                  "description": "report (the default), error, config (.witnyx.yml), init, help, upload, diff or vex."
                }
              },
              "additionalProperties": false
            }
            """;

    @Override
    public McpSchema.Tool definition() {
        return McpSchema.Tool.builder(NAME, WitnyxMcpServer.jsonMapper(), INPUT_SCHEMA)
                .description("Return the JSON Schema of a Witnyx document: the check report (the default), "
                        + "the error document, .witnyx.yml, the init plan, the command reference, the upload "
                        + "document, the diff document or the VEX summary. It reads no file and makes no network "
                        + "request.")
                .annotations(McpSchema.ToolAnnotations.builder().readOnlyHint(true).openWorldHint(false).build())
                .build();
    }

    @Override
    public McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments) {
        for (String argument : arguments.keySet()) {
            if (!argument.equals("name")) {
                throw new WitnyxException(ErrorCode.CONFIG, NAME + " has no argument '" + argument + "'.",
                        "Its only argument is name. " + NAME_HINT, false);
            }
        }
        Object name = arguments.getOrDefault("name", "report");
        if (!(name instanceof String text)) {
            throw new WitnyxException(ErrorCode.CONFIG, "name must be a string.", NAME_HINT, false);
        }
        String key = text.strip().toLowerCase(Locale.ROOT);
        if (!Schemas.NAMES.contains(key)) {
            throw new WitnyxException(ErrorCode.CONFIG, "Unknown schema '" + text + "'.", NAME_HINT, false);
        }
        return ToolResults.jsonText(Schemas.get(key));
    }
}
