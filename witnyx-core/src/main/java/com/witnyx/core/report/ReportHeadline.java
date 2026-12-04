package com.witnyx.core.report;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * One line of a report's headline (Plan 3A ruling 7). The text and Markdown writers share it so they cannot
 * drift apart. In order:
 * <ol>
 *   <li>FAIL when a rule triggered: the exploited count when {@code exploited} triggered, else the rules;</li>
 *   <li>WARN when unresolved exploited findings exist but {@code exploited} did not trigger;</li>
 *   <li>INCOMPLETE when the run is incomplete, naming the required sources that failed;</li>
 *   <li>PASS only when none of the above applies, so an incomplete run is never shown as passing.</li>
 * </ol>
 * {@code text} is plain and may contain outside text (an incomplete run's reasons); each writer makes it safe for
 * its own format.
 */
public record ReportHeadline(Kind kind, String text) {

    public enum Kind { FAIL, WARN, INCOMPLETE, PASS }

    public ReportHeadline {
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(text, "text");
    }

    /** The headline lines of {@code report}; never empty. */
    public static List<ReportHeadline> of(Report report) {
        Result result = report.result();
        int exploited = ReportFindings.unresolved(report.findings(), FindingKind.EXPLOITED).size();
        int malicious = ReportFindings.unresolvedMalicious(report.findings()).size();
        boolean exploitedTriggered = result.triggeredBy().contains("exploited");
        List<ReportHeadline> lines = new ArrayList<>();
        if (Result.FAIL.equals(result.status())) {
            lines.add(new ReportHeadline(Kind.FAIL, exploitedTriggered
                    ? exploitedAndMaliciousText(exploited, malicious) + " — build failed"
                    : "Build failed: --fail-on " + String.join(",", result.triggeredBy())));
        }
        if ((exploited > 0 || malicious > 0) && !exploitedTriggered) {
            lines.add(new ReportHeadline(Kind.WARN, exploitedAndMaliciousText(exploited, malicious)));
        }
        if (!result.complete()) {
            List<String> reasons = incompleteReasons(report);
            lines.add(new ReportHeadline(Kind.INCOMPLETE, notCheckedText(report.sbom().notChecked())
                    + (reasons.isEmpty() ? "" : " (" + String.join("; ", reasons) + ")")));
        }
        if (lines.isEmpty()) {
            long assessed = ReportFindings.withStatus(report.findings(), FindingStatus.NOT_AFFECTED).stream()
                    .filter(f -> f.kind() == FindingKind.EXPLOITED)
                    .count();
            lines.add(new ReportHeadline(Kind.PASS, assessed == 0
                    ? "No actively exploited vulnerabilities found"
                    : "No actively exploited vulnerabilities, apart from " + assessed + " assessed as not affected"));
        }
        return List.copyOf(lines);
    }

    /** Why the run is incomplete: {@code name} or {@code name: message} for each required source that failed. */
    public static List<String> incompleteReasons(Report report) {
        List<String> reasons = new ArrayList<>();
        for (DataSourceStatus source : report.dataSources()) {
            if (source.required() && ("error".equals(source.status()) || "skipped".equals(source.status()))) {
                reasons.add(source.message() == null ? source.name() : source.name() + ": " + source.message());
            }
        }
        return List.copyOf(reasons);
    }

    /** How many components without a versioned package URL a report names before it counts the rest. */
    public static final int MAX_NOT_CHECKED_NAMES = 10;

    /**
     * The components named after "Not checked:", each escaped by the writer, or null when the report names none:
     * those without a package URL with a version, only in a complete run (otherwise every component is not checked).
     * The first {@link #MAX_NOT_CHECKED_NAMES}, then "and N more".
     */
    public static String notCheckedNames(Report report, Function<String, String> escape) {
        List<ComponentRef> components = report.sbom().withoutPackageUrl();
        if (!report.result().complete() || components.isEmpty()) {
            return null;
        }
        int shown = Math.min(components.size(), MAX_NOT_CHECKED_NAMES);
        String names = components.subList(0, shown).stream()
                .map(c -> escape.apply(c.label()))
                .collect(Collectors.joining(", "));
        return shown < components.size() ? names + " and " + (components.size() - shown) + " more" : names;
    }

    /** "1 component not checked" or "N components not checked". */
    public static String notCheckedText(int count) {
        return count == 1 ? "1 component not checked" : count + " components not checked";
    }

    /** "1 actively exploited vulnerability" or "N actively exploited vulnerabilities"; the Markdown writer bolds it. */
    /**
     * What the exploited rule found: known malicious packages first (Plan N1), then actively exploited
     * vulnerabilities. With neither, the exploited count alone, as before.
     */
    static String exploitedAndMaliciousText(long exploited, long malicious) {
        if (malicious == 0) {
            return exploitedText(exploited);
        }
        String packages = malicious == 1 ? "1 known malicious package" : malicious + " known malicious packages";
        return exploited == 0 ? packages : packages + " and " + exploitedText(exploited);
    }

    static String exploitedText(long count) {
        return count == 1
                ? "1 actively exploited vulnerability"
                : count + " actively exploited vulnerabilities";
    }
}
