package com.witnyx.core.report;

import com.witnyx.core.policy.SupportUntil;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

/**
 * End-of-life findings grouped per product and release cycle (Plan 3A ruling 8), for the text and Markdown
 * writers: a Spring application gets one line for Spring Framework 6.0, not one line per artifact. JSON and SARIF
 * keep one finding per component, because each component is its own evidence.
 */
public final class EolGroups {

    /** How many manifest files a group's upgrade hint names, as for one finding (ruling 10). */
    private static final int FILES_SHOWN = 5;

    /** The findings of one product and cycle, in report order. {@code product} is the product's display name. */
    public record EolGroup(String product, String productId, String cycle, List<Finding> findings) {
        public EolGroup {
            findings = List.copyOf(findings);
        }

        /**
         * The group's upgrade hint: the first finding's fix, naming the distinct union of the group's
         * {@code fix.files} in finding order, at most five, so a file of another module does not vanish
         * (ruling 8). Null when the first finding has no fix. Both writers print the group's hint from it.
         */
        public Fix fix() {
            Fix first = findings.getFirst().fix();
            if (first == null) {
                return null;
            }
            List<String> files = findings.stream()
                    .map(Finding::fix)
                    .filter(Objects::nonNull)
                    .flatMap(fix -> fix.files().stream())
                    .distinct()
                    .limit(FILES_SHOWN)
                    .toList();
            return new Fix(first.action(), first.to(), files);
        }
    }

    private EolGroups() {
    }

    /**
     * The group's sentence without its component list, for the text and Markdown writers: "Spring Framework 6.0
     * reached end of life on 2024-06-30 -> upgrade to 7.0.10 in pom.xml". Our words are plain; each outside value
     * (the product and cycle, the dates, the version and the files) passes through {@code escape}, the writer's
     * own. {@code arrow} is the writer's "->" or "→". The first finding decides the wording: HIGH is past end of
     * life, anything else reaches it on a date. The writer appends its own component list.
     */
    public static String sentence(EolGroup group, UnaryOperator<String> escape, String arrow) {
        Finding first = group.findings().getFirst();
        StringBuilder s = new StringBuilder(escape.apply(group.product() + " " + group.cycle()));
        Object eolFrom = first.details().get("eolFrom");
        if (first.severity() == Severity.HIGH) {
            s.append(eolFrom != null
                    ? " reached end of life on " + escape.apply(String.valueOf(eolFrom))
                    : " is past end of life (date not published)");
            Object extended = first.details().get("extendedSupportUntil");
            if (extended != null) {
                s.append("; paid extended support until ").append(escape.apply(String.valueOf(extended)));
            }
            // The group's fix names the manifest files of all its components (ruling 8), not only the first's.
            Fix fix = group.fix();
            if (fix == null || fix.to() == null) {
                s.append(' ').append(arrow).append(" no supported release listed");
            } else {
                String files = fix.files().stream().map(escape).collect(Collectors.joining(", "));
                s.append(' ').append(arrow).append(" upgrade to ").append(escape.apply(fix.to()))
                        .append(files.isEmpty() ? "" : " in " + files);
            }
        } else {
            s.append(" reaches end of life on ").append(escape.apply(String.valueOf(eolFrom)));
        }
        return s.toString();
    }

    /**
     * The end-of-life findings within 90 days of their end, in report order: {@code info}, but not those listed only
     * because of the support period (Plan X6).
     */
    public static List<Finding> soon(Report report) {
        return ReportFindings.unresolved(report.findings(), FindingKind.EOL).stream()
                .filter(f -> ReportFindings.isEndOfLifeSoon(f, report.checkedAt()))
                .toList();
    }

    /**
     * The end-of-life findings listed only because of the declared support period, in report order: not past their
     * end, and more than 90 days from it (Plan X6). Past and 90-day findings that also end before it keep their own
     * blocks, so no component is listed twice.
     */
    public static List<Finding> onlyBeforeSupportEnd(Report report) {
        return ReportFindings.unresolved(report.findings(), FindingKind.EOL).stream()
                .filter(f -> ReportFindings.isOnlyBeforeSupportPeriodEnd(f, report.checkedAt()))
                .toList();
    }

    /**
     * The support-period block's heading without its status, for a report with a {@link Report#supportPeriod()}:
     * "2 components reach end of life before the support period ends (2031-12)". It says "more", or "No other",
     * when findings in the blocks above also end before it, and "Not compared" without end-of-life data. The declared
     * end passes through {@code escape}, the writer's own.
     */
    public static String supportHeading(Report report, UnaryOperator<String> escape) {
        SupportPeriod period = report.supportPeriod();
        String until = " (" + escape.apply(period.until()) + ")";
        if (!period.wasCompared()) {
            return "Not compared with the support period" + until + ": no end-of-life data";
        }
        int shown = onlyBeforeSupportEnd(report).size();
        long above = ReportFindings.unresolved(report.findings(), FindingKind.EOL).stream()
                .filter(ReportFindings::isBeforeSupportPeriodEnd)
                .count() - shown;
        String rest = " end of life before the support period ends" + until;
        if (shown == 0) {
            return (above > 0 ? "No other component" : "No compared component") + " reaches" + rest;
        }
        return shown + (above > 0 ? " more" : "") + (shown == 1 ? " component reaches" : " components reach") + rest;
    }

    /**
     * How many components were compared with the support period, for a report whose {@link Report#supportPeriod()}
     * was compared: "Compared 14 of 212 components: 3 end before the support period ends. The other 198 could not be
     * compared." It says no more about those: endoflife.date may not know them, list no end date for their cycle, or
     * they may have no package URL. Numbers only, so no escaping.
     */
    public static String comparedSentence(Report report) {
        SupportPeriod period = report.supportPeriod();
        int compared = period.compared();
        int all = report.sbom().componentCount();
        if (compared == 0) {
            return "No component could be compared.";
        }
        StringBuilder s = new StringBuilder("Compared ").append(compared).append(" of ").append(all)
                .append(all == 1 ? " component" : " components");
        if (period.endBefore() > 0) {
            s.append(": ").append(period.endBefore()).append(period.endBefore() == 1 ? " ends" : " end")
                    .append(" before the support period ends");
        }
        s.append('.');
        if (all > compared) {
            s.append(" The other ").append(all - compared).append(" could not be compared.");
        }
        return s.toString();
    }

    /**
     * "The declared end of the support period, 2025-06, has passed." when it has, on the day of the check; null
     * otherwise, and for a report with no support period. The date is never refused (Plan X6, decision 7).
     */
    public static String endedSentence(Report report, UnaryOperator<String> escape) {
        SupportPeriod period = report.supportPeriod();
        if (period == null) {
            return null;
        }
        LocalDate day;
        try {
            day = LocalDate.ofInstant(Instant.parse(report.checkedAt()), ZoneOffset.UTC);
        } catch (DateTimeException | NullPointerException e) {
            return null;
        }
        return SupportUntil.parse(period.until()).filter(until -> until.hasEnded(day))
                .map(until -> "The declared end of the support period, " + escape.apply(period.until())
                        + ", has passed.")
                .orElse(null);
    }

    /** Groups on the details {@code productId} and {@code cycle}, in the order each group is first seen. */
    public static List<EolGroup> of(List<Finding> eolFindings) {
        Map<List<String>, List<Finding>> groups = new LinkedHashMap<>();
        for (Finding f : eolFindings) {
            groups.computeIfAbsent(List.of(detail(f, "productId"), detail(f, "cycle")), k -> new ArrayList<>()).add(f);
        }
        List<EolGroup> out = new ArrayList<>(groups.size());
        for (List<Finding> findings : groups.values()) {
            Finding first = findings.getFirst();
            out.add(new EolGroup(detail(first, "product"), detail(first, "productId"), detail(first, "cycle"),
                    findings));
        }
        return List.copyOf(out);
    }

    private static String detail(Finding f, String key) {
        return String.valueOf(f.details().get(key));
    }
}
