package com.witnyx.core.policy;

import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.sbom.Purl;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Applies the "not affected" entries of .witnyx.yml to findings (spec §8.3, Plan 2B ruling 9).
 * <ul>
 *   <li>Only exploited and other vulnerability findings can be assessed.</li>
 *   <li>An entry matches by the finding's ID or any of its aliases, ignoring case, and by package. A package URL
 *       without a version covers every version. The first matching entry wins.</li>
 *   <li>Approved and not expired → not affected. No approvedBy → pending human review, which still counts for
 *       --fail-on. Past its expiry day → active again, with "assessmentExpired".</li>
 *   <li>Not expired, but expiring within {@link #EXPIRY_WARNING_DAYS} days (the expiry day counts as valid) →
 *       "assessmentExpiring" with the expiry date, so the report can say to review it before the build changes
 *       (Plan N1). The window is the one security.txt's Expires gets.</li>
 * </ul>
 * Every matched finding keeps its details and gains the assessment as evidence.
 */
public final class NotAffectedPolicy {

    /** How many days before its expiry an assessment is reported as expiring: the security.txt window. */
    public static final int EXPIRY_WARNING_DAYS = 30;

    /** The details key that holds the expiry date of an assessment that expires within the window. */
    public static final String EXPIRING = "assessmentExpiring";

    private NotAffectedPolicy() {
    }

    /** The findings in the same order, with matched ones re-statused. {@code today} is the run's date in UTC. */
    public static List<Finding> apply(List<Finding> findings, List<NotAffectedEntry> entries, LocalDate today) {
        List<Finding> out = new ArrayList<>(findings.size());
        for (Finding f : findings) {
            out.add(entries == null || entries.isEmpty() ? f : assess(f, entries, today));
        }
        return out;
    }

    private static Finding assess(Finding f, List<NotAffectedEntry> entries, LocalDate today) {
        if (f.kind() != FindingKind.EXPLOITED && f.kind() != FindingKind.VULNERABILITY) {
            return f;
        }
        for (NotAffectedEntry entry : entries) {
            if (matches(entry, f)) {
                return assessed(f, entry, today);
            }
        }
        return f;
    }

    static boolean matches(NotAffectedEntry entry, Finding f) {
        if (f.component() == null || f.component().purl() == null) {
            return false;
        }
        Optional<Purl> purl = Purl.tryParse(f.component().purl());
        if (purl.isEmpty()) {
            return false;
        }
        boolean sameComponent = entry.component().version() == null
                ? purl.get().withoutVersion().canonical().equals(entry.component().withoutVersion().canonical())
                : purl.get().canonical().equals(entry.component().canonical());
        return sameComponent && ids(f).stream().anyMatch(id -> id.equalsIgnoreCase(entry.id()));
    }

    /** The finding's ID and every alias recorded in its details. */
    private static List<String> ids(Finding f) {
        List<String> ids = new ArrayList<>();
        ids.add(f.id());
        if (f.details().get("aliases") instanceof List<?> aliases) {
            aliases.forEach(alias -> ids.add(String.valueOf(alias)));
        }
        return ids;
    }

    private static Finding assessed(Finding f, NotAffectedEntry entry, LocalDate today) {
        Map<String, Object> assessment = new LinkedHashMap<>();
        assessment.put("justification", entry.justification());
        putIfSet(assessment, "note", entry.note());
        putIfSet(assessment, "assessedBy", entry.assessedBy());
        putIfSet(assessment, "approvedBy", entry.approvedBy());
        putIfSet(assessment, "approvedOn", entry.approvedOn() == null ? null : entry.approvedOn().toString());
        assessment.put("expires", entry.expires().toString());

        Map<String, Object> details = new LinkedHashMap<>(f.details());
        details.put("assessment", Collections.unmodifiableMap(assessment));
        FindingStatus status;
        if (today.isAfter(entry.expires())) {
            status = FindingStatus.ACTIVE;
            details.put("assessmentExpired", entry.expires().toString());
        } else if (entry.approved() && entry.approvedOn() != null && entry.approvedOn().isAfter(today)) {
            // ConfigLoader has no clock: a future-dated approval must not count until its day arrives.
            status = FindingStatus.PENDING_REVIEW;
            details.put("assessmentProblem", "approvedOn " + entry.approvedOn() + " is in the future");
        } else {
            status = entry.approved() ? FindingStatus.NOT_AFFECTED : FindingStatus.PENDING_REVIEW;
        }
        // Only an expired entry leaves the finding active; any other is still valid through its expiry day.
        if (status != FindingStatus.ACTIVE && !entry.expires().isAfter(today.plusDays(EXPIRY_WARNING_DAYS))) {
            details.put(EXPIRING, entry.expires().toString());
        }
        return new Finding(f.id(), f.kind(), f.severity(), status, f.component(), details, f.fix(), f.docsUrl());
    }

    private static void putIfSet(Map<String, Object> map, String key, String value) {
        if (value != null) {
            map.put(key, value);
        }
    }
}
