package com.witnyx.core.report;

import com.witnyx.core.policy.FailOnPolicy;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/** Shapes the full list of findings for the report (spec §7.5). */
public final class ReportFindings {

    public static final int VULNERABILITIES_SHOWN = 5;

    /** How many days before its end of life a release cycle is reported, support period or not (spec §7.2). */
    public static final int EOL_SOON_DAYS = 90;

    /** The details key that marks a known malicious package; its value is {@code true} (Plan N1). */
    public static final String MALICIOUS = "malicious";

    /**
     * The details key that marks an end-of-life finding whose release cycle ends on or before the last day of the
     * declared support period; its value is the declared end as written, such as {@code 2031-12} (Plan X6).
     */
    public static final String BEFORE_SUPPORT_PERIOD_END = "beforeSupportPeriodEnd";

    /**
     * The one finding order (spec §12.2, Plan 3A ruling 5): kind in {@link FindingKind} order, then severity in
     * {@link Severity} order (critical first, unknown last), then ID, then package URL with no package URL first.
     * The status does not count, so an assessed finding keeps its place.
     */
    public static final Comparator<Finding> ORDER = Comparator.comparing(Finding::kind)
            .thenComparing(Finding::severity)
            .thenComparing(Finding::id, Comparator.nullsFirst(Comparator.<String>naturalOrder()))
            .thenComparing(ReportFindings::purlOf, Comparator.nullsFirst(Comparator.<String>naturalOrder()));

    private static final List<Severity> COUNTED =
            List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN);

    private ReportFindings() {
    }

    private static String purlOf(Finding f) {
        return f.component() == null ? null : f.component().purl();
    }

    /**
     * Every finding, in order, except that only the first five active vulnerability findings are kept. The
     * vulnerability check sorts most severe first. Assessed findings (not affected or pending human review) are
     * always kept as evidence, and known malicious packages are always kept and not counted among the five.
     */
    public static List<Finding> forReport(List<Finding> all) {
        List<Finding> out = new ArrayList<>();
        int shown = 0;
        for (Finding f : all) {
            if (f.kind() != FindingKind.VULNERABILITY || f.status() != FindingStatus.ACTIVE || isMalicious(f)) {
                out.add(f);
            } else if (shown < VULNERABILITIES_SHOWN) {
                out.add(f);
                shown++;
            }
        }
        return out;
    }

    /** The known malicious packages that still count: every status but not affected, in the list's order. */
    public static List<Finding> unresolvedMalicious(List<Finding> findings) {
        return findings.stream().filter(f -> isMalicious(f) && f.status() != FindingStatus.NOT_AFFECTED).toList();
    }

    /** A vulnerability finding for a known malicious package: its details carry {@code malicious: true}. */
    public static boolean isMalicious(Finding f) {
        return f.kind() == FindingKind.VULNERABILITY && Boolean.TRUE.equals(f.details().get(MALICIOUS));
    }

    /**
     * An end-of-life finding whose release cycle ends before the declared support period does: its details carry
     * {@link #BEFORE_SUPPORT_PERIOD_END}. Past and 90-day findings can carry it too.
     */
    public static boolean isBeforeSupportPeriodEnd(Finding f) {
        return f.kind() == FindingKind.EOL && f.details().get(BEFORE_SUPPORT_PERIOD_END) != null;
    }

    /**
     * An end-of-life finding that is there only because of the support period: not past its end of life, and its end
     * more than {@value #EOL_SOON_DAYS} days after the day of the check ({@code checkedAt}, UTC). The text, Markdown
     * and HTML reports list these in a block of their own, apart from those within 90 days, which may carry the
     * marker too.
     */
    public static boolean isOnlyBeforeSupportPeriodEnd(Finding f, String checkedAt) {
        if (!isBeforeSupportPeriodEnd(f) || f.severity() != Severity.INFO || f.details().get("eolFrom") == null) {
            return false;
        }
        try {
            LocalDate day = LocalDate.ofInstant(Instant.parse(checkedAt), ZoneOffset.UTC);
            return LocalDate.parse(String.valueOf(f.details().get("eolFrom"))).isAfter(day.plusDays(EOL_SOON_DAYS));
        } catch (DateTimeException | NullPointerException e) {
            return false; // a report built by hand with no usable date: shown with the 90-day findings, as before
        }
    }

    /** The end-of-life findings within 90 days of their end: {@code info}, and not only before the support end. */
    public static boolean isEndOfLifeSoon(Finding f, String checkedAt) {
        return f.kind() == FindingKind.EOL && f.severity() == Severity.INFO
                && !isOnlyBeforeSupportPeriodEnd(f, checkedAt);
    }

    /** An end-of-life finding for a release cycle already past its end of life (not one that ends within 90 days). */
    public static boolean isPastEndOfLife(Finding f) {
        return f.kind() == FindingKind.EOL && f.severity() == Severity.HIGH;
    }

    /** The findings with this status, in their order. */
    public static List<Finding> withStatus(List<Finding> findings, FindingStatus status) {
        return findings.stream().filter(f -> f.status() == status).toList();
    }

    /**
     * The findings of {@code kind} that are not assessed as not affected (active or pending human review), in list
     * order. The one filter the headline, the writers and the sample reports share, with
     * {@link FailOnPolicy#isUnresolved} as the one definition of "unresolved".
     */
    public static List<Finding> unresolved(List<Finding> findings, FindingKind kind) {
        return findings.stream().filter(f -> f.kind() == kind && FailOnPolicy.isUnresolved(f)).toList();
    }

    /**
     * The notes after an exploited finding's line: when CISA listed it, ransomware use, the ENISA ID, then
     * {@link #statusNotes}. Our words are plain; each outside value passes through {@code escape}, the writer's
     * own escaping ({@code TerminalText::safe} for text, {@code MarkdownText::code} for Markdown), so the text and
     * Markdown notes cannot drift apart.
     */
    public static List<String> exploitedNotes(Finding f, UnaryOperator<String> escape) {
        List<String> notes = new ArrayList<>();
        Object added = f.details().get("kevDateAdded");
        if (added != null) {
            notes.add("on CISA's exploited list since " + escape.apply(String.valueOf(added)));
        }
        if (Boolean.TRUE.equals(f.details().get("knownRansomwareUse"))) {
            notes.add("used in ransomware");
        }
        Object euvdId = f.details().get("euvdId");
        if (euvdId != null) {
            notes.add("also listed by ENISA as " + escape.apply(String.valueOf(euvdId)));
        }
        notes.addAll(statusNotes(f, escape));
        return List.copyOf(notes);
    }

    /** The notes for an exploited or vulnerability line: a pending assessment, or one that expired. */
    public static List<String> statusNotes(Finding f, UnaryOperator<String> escape) {
        List<String> notes = new ArrayList<>();
        if (f.status() == FindingStatus.PENDING_REVIEW) {
            notes.add("pending human review");
        }
        Object expired = f.details().get("assessmentExpired");
        if (expired != null) {
            notes.add("assessment expired on " + escape.apply(String.valueOf(expired)));
        }
        return List.copyOf(notes);
    }

    /**
     * What follows an assessed finding's ID and component, for the text and Markdown writers: ": justification",
     * then a parenthesis. An approved (not-affected) finding gets "approved by A on D; expires E". Any other
     * finding is pending: "proposed by P; needs approvedBy from a person; &lt;problem&gt;", led by "pending human review"
     * when {@code labelPending} is true (Markdown has no heading that says so). Our words are plain; each outside
     * value passes through {@code escape}, the writer's own.
     */
    public static String assessmentSuffix(Finding f, UnaryOperator<String> escape, boolean labelPending) {
        StringBuilder s = new StringBuilder();
        Map<?, ?> a = f.details().get("assessment") instanceof Map<?, ?> m ? m : Map.of();
        if (a.get("justification") != null) {
            s.append(": ").append(escape.apply(String.valueOf(a.get("justification"))));
        }
        List<String> parts = new ArrayList<>();
        if (f.status() == FindingStatus.NOT_AFFECTED) {
            // ConfigLoader always sets approvedOn with approvedBy; a library caller's finding may not.
            String approval = "approved by " + escape.apply(String.valueOf(a.get("approvedBy")));
            if (a.get("approvedOn") != null) {
                approval += " on " + escape.apply(String.valueOf(a.get("approvedOn")));
            }
            parts.add(approval);
            if (a.get("expires") != null) {
                // NotAffectedPolicy marks an assessment that expires within 30 days (Plan N1).
                parts.add("expires " + escape.apply(String.valueOf(a.get("expires")))
                        + (f.details().get("assessmentExpiring") != null ? ", within 30 days" : ""));
            }
        } else {
            if (labelPending) {
                parts.add("pending human review");
            }
            if (a.get("assessedBy") != null) {
                parts.add("proposed by " + escape.apply(String.valueOf(a.get("assessedBy"))));
            }
            parts.add("needs approvedBy from a person");
            Object problem = f.details().get("assessmentProblem");
            if (problem != null) {
                parts.add(escape.apply(String.valueOf(problem)));
            }
        }
        return s.append(" (").append(String.join("; ", parts)).append(')').toString();
    }

    /**
     * The counts the text and Markdown writers show for "Other known vulnerabilities" (Plan 3B ruling 10): the
     * summary's counts without the vulnerabilities pending human review, which the writers count under their own
     * heading, and without any severity whose count is then 0. The report keeps every pending finding, so the
     * difference is exact. Null when the summary has no counts (OSV gave no answer); empty when none is left.
     */
    public static Map<String, Integer> activeVulnerabilityCounts(Report report) {
        Map<String, Integer> counts = report.summary().vulnerabilities();
        if (counts == null) {
            return null;
        }
        Map<String, Integer> active = new LinkedHashMap<>(counts);
        for (Finding f : withStatus(report.findings(), FindingStatus.PENDING_REVIEW)) {
            if (f.kind() == FindingKind.VULNERABILITY) {
                active.computeIfPresent(f.severity().id(), (severity, n) -> n - 1);
            }
        }
        active.values().removeIf(n -> n == null || n <= 0);
        return Collections.unmodifiableMap(active);
    }

    /** Unresolved vulnerability findings by severity, always with the keys critical, high, medium, low, unknown. */
    public static Map<String, Integer> vulnerabilityCounts(List<Finding> all) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        COUNTED.forEach(s -> counts.put(s.id(), 0));
        for (Finding f : all) {
            if (f.kind() == FindingKind.VULNERABILITY && f.status() != FindingStatus.NOT_AFFECTED) {
                counts.merge(f.severity().id(), 1, Integer::sum);
            }
        }
        return counts;
    }
}
