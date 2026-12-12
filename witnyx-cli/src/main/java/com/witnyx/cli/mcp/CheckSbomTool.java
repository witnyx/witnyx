package com.witnyx.cli.mcp;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.CheckRequest;
import com.witnyx.cli.CheckRun;
import com.witnyx.cli.ErrorOutput;
import com.witnyx.cli.SbomSource;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.Report;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * {@code check_sbom} (Plan 5 ruling 8): the release security check through {@link CheckRun}, as an agent, with the v1
 * report as the result. The report's exit code means what it does on the command line, so a triggered rule is a
 * normal result, not a tool error. A check that cannot run is a tool error holding the v1 error document. The report
 * is kept for {@code explain_finding} (ruling 10).
 *
 * <p>The tool checks its own arguments (ruling 3): the server accepts any value, and a wrong one here is WX-CONFIG.
 * The static helpers are shared with {@link ExplainFindingTool}, which takes the same {@code sbom} and
 * {@code repoDir}.
 */
final class CheckSbomTool implements McpTool {

    static final String NAME = "check_sbom";

    private static final Set<String> ARGUMENTS = Set.of("sbom", "repoDir", "failOn", "offline", "timeoutSeconds");
    private static final String ARGUMENT_LIST = "sbom, repoDir, failOn, offline and timeoutSeconds";
    /** The longest time budget an agent may ask for: ten minutes, five times the default --timeout. */
    static final int MAX_TIMEOUT_SECONDS = 600;
    private static final String SCHEMA_HINT = "tools/list gives every argument of the tool and its type.";

    private static final Map<String, Object> INPUT_SCHEMA = schema("""
            {
              "type": "object",
              "properties": {
                "sbom": {
                  "type": "string",
                  "description": "Path of the SBOM (CycloneDX JSON or XML, SPDX 2.2 or 2.3 JSON), relative to the folder the server was started for; it must lie inside repoDir. Leave it out to check the first match in repoDir of bom.json, bom.xml, *.cdx.json, *.cdx.xml, *.spdx.json, target/bom.json and build/reports/bom.json."
                },
                "repoDir": {
                  "type": "string",
                  "description": "The repository folder, relative to the folder the server was started for, and inside it (default: that folder). .witnyx.yml, SECURITY.md and security.txt are read from it."
                },
                "failOn": {
                  "type": "string",
                  "description": "When the check fails, comma-separated: exploited, critical, high, eol, quality:<min %> or none (default: failOn in .witnyx.yml, else exploited)."
                },
                "offline": {
                  "type": "boolean",
                  "description": "Use cached data only (default: false). OSV has no cached copy, so an offline check is always incomplete."
                },
                "timeoutSeconds": {
                  "type": "integer",
                  "minimum": 1,
                  "maximum": 600,
                  "description": "Time budget for the network requests, in seconds, at most 600 (default: the server's --timeout)."
                }
              },
              "additionalProperties": false
            }
            """);

    private final McpContext context;

    CheckSbomTool(McpContext context) {
        this.context = context;
    }

    @Override
    public McpSchema.Tool definition() {
        return McpSchema.Tool.builder(NAME, INPUT_SCHEMA)
                .title("Release security check")
                .description("Run the Witnyx release security check on an SBOM and return the JSON report "
                        + "(https://witnyx.dev/schemas/report/v1.json): actively exploited vulnerabilities, "
                        + "end-of-life components, SBOM quality and disclosure readiness. Package IDs and versions "
                        + "are sent to OSV. result.exitCode 1 means the failure rule triggered, not that the tool "
                        + "failed; when result.complete is false, the check is incomplete. Relay regulatoryNote.text "
                        + "verbatim and follow agentNotes. A check that cannot run returns the error document "
                        + "(https://witnyx.dev/schemas/error/v1.json) with isError true.")
                .annotations(McpSchema.ToolAnnotations.builder().readOnlyHint(true).openWorldHint(true).build())
                .build();
    }

    @Override
    public McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments) {
        try {
            Map<String, Object> given = arguments == null ? Map.of() : arguments;
            refuseUnknown(NAME, given, ARGUMENTS, ARGUMENT_LIST);
            Target target = target(given, context);
            String failOn = text(given, "failOn");
            if (failOn != null) {
                FailOnRule.parse(Arrays.asList(failOn.split(",", -1)), "failOn"); // its errors name failOn
            }
            boolean offline = flag(given, "offline");
            Duration timeout = seconds(given, "timeoutSeconds", context.timeout());
            return ToolResults.json(check(context, target, caller(exchange), failOn, offline, timeout));
        } catch (WitnyxException e) {
            return ToolResults.error(e);
        } catch (RuntimeException e) {
            return ToolResults.error(internal(e));
        }
    }

    /**
     * Runs the check on {@code target} through {@link CheckRun}, keeps the report in the session's cache under the
     * SBOM it checked, with how the SBOM and {@code .witnyx.yml} stood before the check read them, and returns it.
     * Nothing is printed: in {@code mcp} mode standard output is JSON-RPC only. The cache keeps the report only if no
     * {@code propose_not_affected} call changed the folder while the check ran (see {@link ReportCache}).
     */
    static Report check(McpContext context, Target target, Caller caller, String failOn, boolean offline,
                        Duration timeout) {
        long generation = context.cache().generation(target.repoDir()); // before .witnyx.yml is read
        // How the files stood before they were read: a change during the check makes the report stale too.
        ReportCache.FileStamp config = ReportCache.FileStamp.of(ReportCache.configOf(target.repoDir()));
        AtomicReference<ReportCache.FileStamp> sbom = new AtomicReference<>(
                target.sbom() == null ? null : ReportCache.FileStamp.of(target.sbom()));
        // No --security-md-url and no --support-until: an agent never sets either (Plan X6, decision 8).
        CheckRun.Loaded loaded = CheckRun.load(new CheckRequest(target.source(), target.repoDir(), null, failOn, null,
                null, null, null, null, false, offline, timeout, context.cacheDir(), context.feeds(), caller),
                ToolSbomHints.HINTS, found -> sbom.set(ReportCache.FileStamp.of(found)));
        Report report = loaded.run(context.clock());
        context.cache().put(Path.of(loaded.sbomName()), target.repoDir(), generation,
                new ReportCache.Basis(sbom.get(), config), report);
        return report;
    }

    /**
     * Who calls: always an agent, so the report carries the agent notes, named by the client's
     * {@code clientInfo.name}. {@link Caller} leaves out a name that is not plain (Plan 5 ruling 7).
     */
    static Caller caller(McpSyncServerExchange exchange) {
        McpSchema.Implementation client = exchange == null ? null : exchange.getClientInfo();
        return Caller.agent(client == null ? null : client.name(), "mcp");
    }

    /**
     * Which SBOM in which repository folder, both by their real paths inside the server's root (ruling 12).
     * {@code sbom} is null when discovery finds the SBOM in {@code repoDir}.
     */
    record Target(SbomSource source, Path sbom, Path repoDir) {
    }

    /**
     * The {@code repoDir} and {@code sbom} arguments. Both are resolved against the server's root and must lie inside
     * it (ruling 12), and the SBOM must also lie inside {@code repoDir}. Only then is a missing folder or file
     * reported, so an error never says what exists outside the root. This check gives a clear message early; the
     * read itself goes through {@link SbomSource.InRepository}, never {@link SbomSource.Given}, so a link swapped in
     * after the check is not followed out of the root either.
     */
    static Target target(Map<String, Object> arguments, McpContext context) {
        String repoArgument = text(arguments, "repoDir");
        Path repoDir = ToolPaths.resolve(context.repoDir(), repoArgument == null ? "." : repoArgument, "repoDir");
        if (!Files.isDirectory(repoDir)) {
            throw invalid("repoDir is not a directory: " + repoDir + ".",
                    "Give the repository folder, or leave repoDir out to use the folder the server was started for.");
        }
        String sbomArgument = text(arguments, "sbom");
        if (sbomArgument == null) {
            return new Target(new SbomSource.Discover(), null, repoDir);
        }
        Path sbom = ToolPaths.resolve(context.repoDir(), sbomArgument, "sbom");
        if (!sbom.startsWith(repoDir)) {
            throw invalid("sbom is outside repoDir.", "Give the path of an SBOM inside repoDir, relative to the "
                    + "folder the server was started for, or leave sbom out to find it in repoDir.");
        }
        return new Target(new SbomSource.InRepository(context.repoDir(), sbom), sbom, repoDir);
    }

    /** Refuses the first argument, in name order, that {@code tool} does not have. */
    static void refuseUnknown(String tool, Map<String, Object> arguments, Set<String> known, String list) {
        Optional<String> unknown = arguments.keySet().stream().filter(name -> !known.contains(name)).sorted()
                .findFirst();
        if (unknown.isPresent()) {
            throw invalid(tool + " has no argument " + unknown.get() + ".", "Its arguments are " + list + ".");
        }
    }

    /** A string argument; null when it is left out or null. An empty one is refused. */
    static String text(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return null;
        }
        if (!(value instanceof String text)) {
            throw invalid(name + " must be a string.", SCHEMA_HINT);
        }
        if (text.isBlank()) {
            throw invalid(name + " is empty.", "Give a value, or leave " + name + " out.");
        }
        return text;
    }

    /** A boolean argument; false when it is left out or null. */
    private static boolean flag(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return false;
        }
        if (!(value instanceof Boolean flag)) {
            throw invalid(name + " must be true or false.", SCHEMA_HINT);
        }
        return flag;
    }

    /**
     * A whole number of seconds from 1 to {@link #MAX_TIMEOUT_SECONDS}; {@code fallback} when it is left out or null.
     * The maximum keeps an agent from holding a check open for days (audit 2026-12-02); the operator's own --timeout
     * has none. Any JSON integer counts, as JSON Schema counts it (issue #9): the JSON parser gives an Integer, a Long
     * or a BigInteger by size, and a Double or a BigDecimal for 120.0 or 1.2E+2.
     */
    private static Duration seconds(Map<String, Object> arguments, String name, Duration fallback) {
        Object value = arguments.get(name);
        if (value == null) {
            return fallback;
        }
        BigDecimal seconds = value instanceof Number number ? decimal(number) : null;
        if (seconds != null && seconds.stripTrailingZeros().scale() <= 0 && seconds.compareTo(BigDecimal.ONE) >= 0
                && seconds.compareTo(BigDecimal.valueOf(MAX_TIMEOUT_SECONDS)) <= 0) {
            return Duration.ofSeconds(seconds.longValueExact());
        }
        throw invalid(name + " must be a whole number of seconds from 1 to " + MAX_TIMEOUT_SECONDS + ".",
                "For example 120, or leave " + name + " out to use the server's --timeout.");
    }

    /** {@code number} exactly, from its decimal text; null for NaN or an infinity, which are not JSON numbers. */
    private static BigDecimal decimal(Number number) {
        try {
            return new BigDecimal(number.toString());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** A wrong argument: WX-CONFIG, a tool error, never a protocol error (ruling 8). */
    static WitnyxException invalid(String message, String hint) {
        return new WitnyxException(ErrorCode.CONFIG, message, hint, false);
    }

    /** Anything unexpected as WX-INTERNAL, without a stack trace (spec §14), with the command line's hint. */
    static WitnyxException internal(RuntimeException e) {
        return ErrorOutput.internal(e);
    }

    /** A JSON Schema written as JSON text, as the map the SDK takes, in the text's order. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> schema(String json) {
        try {
            return new ObjectMapper().readValue(json, Map.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A tool's input schema is not JSON: " + e.getOriginalMessage(), e);
        }
    }
}
