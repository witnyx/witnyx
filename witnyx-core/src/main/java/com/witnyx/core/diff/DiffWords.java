package com.witnyx.core.diff;

import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Severity;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * The words the text and Markdown diffs share: the summary of each part and the labels of kinds and statuses. A
 * label is null for a value Witnyx does not know, which the writer then shows as outside text. Nothing here holds
 * outside text.
 */
final class DiffWords {

    /** What explains why ordinary vulnerabilities are only counted (Plan X1, decision 2). */
    static final String COUNTED = "A report lists at most five of them, so they are compared by count.";

    static final String NOT_KNOWN = "not known";

    private static final List<String> SEVERITIES = List.of(Severity.CRITICAL.id(), Severity.HIGH.id(),
            Severity.MEDIUM.id(), Severity.LOW.id(), Severity.UNKNOWN.id());

    private DiffWords() {
    }

    /** "Components: 1 added, 2 updated", or "Components: no changes". */
    static String components(SbomDiff c) {
        List<String> parts = new ArrayList<>();
        count(parts, c.added().size(), "added");
        count(parts, c.removed().size(), "removed");
        count(parts, c.updated().size(), "updated");
        if (!c.licenceChanges().isEmpty()) {
            parts.add(c.licenceChanges().size() + (c.licenceChanges().size() == 1 ? " licence change"
                    : " licence changes"));
        }
        return "Components: " + (parts.isEmpty() ? "no changes" : String.join(", ", parts));
    }

    /** "Findings: 2 new (1 actively exploited), 1 gone, 1 changed status", or "Findings: no changes". */
    static String findings(FindingsDiff f) {
        List<String> parts = new ArrayList<>();
        if (!f.newFindings().isEmpty()) {
            long exploited = f.newFindings().stream().filter(n -> FindingKind.EXPLOITED.id().equals(n.kind())).count();
            long malicious = f.newFindings().stream().filter(ReportFinding::malicious).count();
            List<String> which = new ArrayList<>();
            if (exploited > 0) {
                which.add(exploited + " actively exploited");
            }
            if (malicious > 0) {
                which.add(malicious + (malicious == 1 ? " known malicious package" : " known malicious packages"));
            }
            parts.add(f.newFindings().size() + " new" + (which.isEmpty() ? "" : " (" + String.join(", ", which) + ")"));
        }
        count(parts, f.gone().size(), "gone");
        count(parts, f.statusChanged().size(), "changed status");
        if (parts.isEmpty()) {
            return "Findings: " + (f.isEmpty() ? "no changes" : "none new or gone; the counts changed");
        }
        return "Findings: " + String.join(", ", parts);
    }

    /** The label of a finding: "Known malicious package" for one, else its kind's; null for an unknown kind. */
    static String kind(ReportFinding f) {
        if (f.malicious()) {
            return "Known malicious package";
        }
        return kind(f.kind());
    }

    static String kind(String kind) {
        return label(kind, k -> switch (k) {
            case EXPLOITED -> "Actively exploited";
            case EOL -> "End of life";
            case QUALITY -> "SBOM quality";
            case DISCLOSURE -> "Disclosure";
            case VULNERABILITY -> "Vulnerability";
        });
    }

    /** "active", "assessed as not affected" or "pending human review"; null for an unknown status. */
    static String status(String status) {
        for (FindingStatus s : FindingStatus.values()) {
            if (s.id().equals(status)) {
                return switch (s) {
                    case ACTIVE -> "active";
                    case NOT_AFFECTED -> "assessed as not affected";
                    case PENDING_REVIEW -> "pending human review";
                };
            }
        }
        return null;
    }

    /** Whether {@code severity} is one Witnyx writes, so it can be printed as it is. */
    static boolean knownSeverity(String severity) {
        for (Severity s : Severity.values()) {
            if (s.id().equals(severity)) {
                return true;
            }
        }
        return false;
    }

    /** The severities of two count maps: Witnyx's five in their order, then any other in first-seen order. */
    static List<String> severities(Map<String, Integer> older, Map<String, Integer> newer) {
        Set<String> all = new LinkedHashSet<>(SEVERITIES);
        if (older != null) {
            all.addAll(older.keySet());
        }
        if (newer != null) {
            all.addAll(newer.keySet());
        }
        return List.copyOf(all);
    }

    /** A count of one map, "not known" when the report has no counts because OSV did not answer. */
    static String count(Map<String, Integer> counts, String severity) {
        return counts == null ? NOT_KNOWN : String.valueOf(counts.getOrDefault(severity, 0));
    }

    static String pass(boolean pass) {
        return pass ? "pass" : "fail";
    }

    private static void count(List<String> parts, int n, String what) {
        if (n > 0) {
            parts.add(n + " " + what);
        }
    }

    private static String label(String kind, Function<FindingKind, String> labels) {
        for (FindingKind k : FindingKind.values()) {
            if (k.id().equals(kind)) {
                return labels.apply(k);
            }
        }
        return null;
    }
}
