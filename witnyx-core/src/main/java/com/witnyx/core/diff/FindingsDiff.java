package com.witnyx.core.diff;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The findings of two reports compared (Plan X1, decision 2). Findings that a report lists in full (every kind but
 * the ordinary vulnerability) are new, gone or changed status. A report lists only five active vulnerabilities, so
 * ordinary vulnerabilities only change status, where both reports list them, and are otherwise compared by their
 * counts. Each list is in the report's order.
 *
 * @param oldVulnerabilities the old report's vulnerability counts by severity; null when OSV did not answer
 * @param newVulnerabilities the same for the new report
 */
public record FindingsDiff(List<ReportFinding> newFindings, List<ReportFinding> gone,
                           List<StatusChange> statusChanged, Map<String, Integer> oldVulnerabilities,
                           Map<String, Integer> newVulnerabilities, int oldNotAffected, int newNotAffected,
                           int oldPendingReview, int newPendingReview) {

    /** One finding on both sides with another status, such as active and then assessed as not affected. */
    public record StatusChange(ReportFinding older, ReportFinding newer) {
    }

    public FindingsDiff {
        newFindings = List.copyOf(newFindings);
        gone = List.copyOf(gone);
        statusChanged = List.copyOf(statusChanged);
        oldVulnerabilities = copy(oldVulnerabilities);
        newVulnerabilities = copy(newVulnerabilities);
    }

    public static FindingsDiff of(ReportFile older, ReportFile newer) {
        List<ReportFinding> added = new ArrayList<>();
        List<ReportFinding> gone = new ArrayList<>();
        List<StatusChange> changed = new ArrayList<>();
        Map<String, List<ReportFinding>> old = byKey(older.findings());
        Map<String, List<ReportFinding>> now = byKey(newer.findings());
        for (Map.Entry<String, List<ReportFinding>> e : old.entrySet()) {
            List<ReportFinding> was = e.getValue();
            List<ReportFinding> is = now.getOrDefault(e.getKey(), List.of());
            pair(was, is, changed, gone, added);
        }
        now.forEach((key, is) -> {
            if (!old.containsKey(key)) {
                pair(List.of(), is, changed, gone, added);
            }
        });
        added.sort(ReportFinding.ORDER);
        gone.sort(ReportFinding.ORDER);
        changed.sort((a, b) -> ReportFinding.ORDER.compare(a.newer(), b.newer()));
        return new FindingsDiff(added, gone, changed, older.vulnerabilities(), newer.vulnerabilities(),
                older.notAffected(), newer.notAffected(), older.pendingReview(), newer.pendingReview());
    }

    /** Whether nothing differs: no finding new, gone or changed, and the same counts. */
    public boolean isEmpty() {
        return newFindings.isEmpty() && gone.isEmpty() && statusChanged.isEmpty()
                && Objects.equals(oldVulnerabilities, newVulnerabilities)
                && oldNotAffected == newNotAffected && oldPendingReview == newPendingReview;
    }

    /**
     * Pairs the findings of one key: first those on the same component version, then the rest in order. A pair with
     * two statuses is a status change. What is left over is gone or new, but only for a finding the reports list in
     * full: an ordinary vulnerability left over may only be one the other report did not list.
     */
    private static void pair(List<ReportFinding> was, List<ReportFinding> is, List<StatusChange> changed,
                             List<ReportFinding> gone, List<ReportFinding> added) {
        List<ReportFinding> left = new ArrayList<>(was);
        List<ReportFinding> right = new ArrayList<>(is);
        for (ReportFinding w : was) {
            ReportFinding same = right.stream().filter(r -> Objects.equals(r.version(), w.version())).findFirst()
                    .orElse(null);
            if (same != null) {
                compare(w, same, changed);
                left.remove(w);
                right.remove(same);
            }
        }
        while (!left.isEmpty() && !right.isEmpty()) {
            compare(left.removeFirst(), right.removeFirst(), changed);
        }
        left.stream().filter(ReportFinding::listedInFull).forEach(gone::add);
        right.stream().filter(ReportFinding::listedInFull).forEach(added::add);
    }

    private static void compare(ReportFinding was, ReportFinding is, List<StatusChange> changed) {
        if (!was.status().equals(is.status())) {
            changed.add(new StatusChange(was, is));
        }
    }

    private static Map<String, List<ReportFinding>> byKey(List<ReportFinding> findings) {
        Map<String, List<ReportFinding>> byKey = new LinkedHashMap<>();
        findings.forEach(f -> byKey.computeIfAbsent(f.key(), k -> new ArrayList<>()).add(f));
        return byKey;
    }

    private static Map<String, Integer> copy(Map<String, Integer> counts) {
        return counts == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(counts));
    }
}
