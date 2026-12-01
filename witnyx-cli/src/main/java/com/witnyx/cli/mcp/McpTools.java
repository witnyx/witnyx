package com.witnyx.cli.mcp;

import java.util.List;

/**
 * The tools of {@code witnyx mcp} (Plan 5, interface 2), one per line, in the order {@code tools/list} shows
 * them.
 */
final class McpTools {

    private McpTools() {
    }

    static List<McpTool> all(McpContext context) {
        return List.of(
                new ReportSchemaTool(),
                new CheckSbomTool(context),
                new ExplainFindingTool(context),
                new ProposeNotAffectedTool(context));
    }
}
