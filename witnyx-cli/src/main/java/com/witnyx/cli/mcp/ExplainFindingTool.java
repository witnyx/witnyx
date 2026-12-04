package com.witnyx.cli.mcp;

import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.Report;
import com.witnyx.core.sbom.SbomDiscovery;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * {@code explain_finding} (Plan 5 ruling 8): one finding of a report, by its id, with a fixed explanation of its kind,
 * its fix, its docsUrl and the next actions that name its component. The report is this session's last
 * {@code check_sbom} report for the same SBOM and folder (ruling 10), while neither the SBOM nor {@code .witnyx.yml}
 * has changed since; without one, the check runs first and its report is kept. The id is matched without regard to letter case, and every finding with it is returned: one CVE
 * can affect several components.
 */
final class ExplainFindingTool implements McpTool {

    static final String NAME = "explain_finding";

    private static final Set<String> ARGUMENTS = Set.of("id", "sbom", "repoDir");
    private static final String ARGUMENT_LIST = "id, sbom and repoDir";

    private static final Map<String, Object> INPUT_SCHEMA = CheckSbomTool.schema("""
            {
              "type": "object",
              "properties": {
                "id": {
                  "type": "string",
                  "description": "The id of a finding in the check_sbom report, such as CVE-2021-44228 or quality:eu-minimum."
                },
                "sbom": {
                  "type": "string",
                  "description": "Path of the SBOM, as given to check_sbom: relative to the folder the server was started for, and inside repoDir. Leave it out for the SBOM that check_sbom finds by itself."
                },
                "repoDir": {
                  "type": "string",
                  "description": "The repository folder, as given to check_sbom: relative to the folder the server was started for, and inside it (default: that folder)."
                }
              },
              "required": ["id"],
              "additionalProperties": false
            }
            """);

    private final McpContext context;

    ExplainFindingTool(McpContext context) {
        this.context = context;
    }

    @Override
    public McpSchema.Tool definition() {
        return McpSchema.Tool.builder(NAME, INPUT_SCHEMA)
                .title("Explain a finding")
                .description("Explain one finding of the release security check by its id: what it means, its fix, "
                        + "its docsUrl and the next actions that name its component. Uses this session's last "
                        + "check_sbom report for the same SBOM and repoDir, or runs the check when there is none or "
                        + "the SBOM or .witnyx.yml changed since. An id that matches no finding is an error.")
                .annotations(McpSchema.ToolAnnotations.builder().readOnlyHint(true).openWorldHint(true).build())
                .build();
    }

    @Override
    public McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments) {
        try {
            Map<String, Object> given = arguments == null ? Map.of() : arguments;
            CheckSbomTool.refuseUnknown(NAME, given, ARGUMENTS, ARGUMENT_LIST);
            String id = CheckSbomTool.text(given, "id");
            if (id == null) {
                throw CheckSbomTool.invalid(NAME + " needs id.", "Give the id of a finding in the check_sbom report.");
            }
            CheckSbomTool.Target target = CheckSbomTool.target(given, context);
            // The cache is keyed by the SBOM that was checked, so discovery runs first; it only lists files.
            Path sbom = target.sbom() != null ? target.sbom() : SbomDiscovery.find(target.repoDir());
            Report report = context.cache().get(sbom, target.repoDir()).orElseGet(() -> CheckSbomTool.check(context,
                    target, CheckSbomTool.caller(exchange), null, false, context.timeout()));
            List<Finding> matches = report.findings().stream().filter(f -> f.id().equalsIgnoreCase(id)).toList();
            if (matches.isEmpty()) {
                throw CheckSbomTool.invalid("No finding has the id " + id + " in the report on " + sbom + ".",
                        "Use the id of a finding in the check_sbom report.");
            }
            return ToolResults.json(explanation(id, matches, report));
        } catch (WitnyxException e) {
            return ToolResults.error(e);
        } catch (RuntimeException e) {
            return ToolResults.error(CheckSbomTool.internal(e));
        }
    }

    /**
     * The result: each matching finding with its explanation, fix, docsUrl and next actions; the report's regulatory
     * note, unchanged, when a match is an exploited finding and the report carries one; and the agent notes.
     */
    private static Map<String, Object> explanation(String id, List<Finding> matches, Report report) {
        List<Map<String, Object>> explained = new ArrayList<>();
        for (Finding finding : matches) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("finding", finding);
            item.put("explanation", FindingExplanations.of(finding));
            item.put("fix", finding.fix());
            item.put("docsUrl", finding.docsUrl());
            item.put("nextActions", actionsNaming(finding, report.nextActions()));
            explained.add(item);
        }
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("id", id);
        document.put("findings", explained);
        if (report.regulatoryNote() != null && matches.stream().anyMatch(f -> f.kind() == FindingKind.EXPLOITED)) {
            document.put("regulatoryNote", report.regulatoryNote());
        }
        document.put("agentNotes", report.agentNotes());
        return document;
    }

    /**
     * The report's next actions that name both the finding's ID and its component, each as a whole word; none
     * without a component. Every action about a component names the finding's ID too, and requiring both keeps a
     * component named like a common word, such as "to", from matching every sentence (audit 2026-12-02).
     */
    static List<String> actionsNaming(Finding finding, List<String> actions) {
        if (finding.component() == null || finding.component().name() == null) {
            return List.of();
        }
        Pattern id = wholeWord(finding.id());
        Pattern name = wholeWord(finding.component().name());
        return actions.stream().filter(action -> id.matcher(action).find() && name.matcher(action).find()).toList();
    }

    /** {@code text} where white space, brackets, a comma or a colon, or the start or end, comes before and after. */
    private static Pattern wholeWord(String text) {
        return Pattern.compile("(?<![^\\s(\\[])" + Pattern.quote(text) + "(?![^\\s)\\],:])");
    }
}
