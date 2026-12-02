package com.witnyx.core.report;

import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.witnyx.core.testing.TestFindings.docsUrl;
import static com.witnyx.core.testing.TestFindings.finding;
import static org.assertj.core.api.Assertions.assertThat;

class ReportFindingsTest {

    @Test
    void picksFindingsByStatusInOrder() {
        Finding active = finding("V-1", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE);
        Finding assessedFirst = finding("V-2", FindingKind.VULNERABILITY, Severity.LOW, FindingStatus.NOT_AFFECTED);
        Finding pending = finding("V-3", FindingKind.VULNERABILITY, Severity.LOW, FindingStatus.PENDING_REVIEW);
        Finding assessedSecond = finding("CVE-1", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.NOT_AFFECTED);
        List<Finding> all = List.of(active, assessedFirst, pending, assessedSecond);

        assertThat(ReportFindings.withStatus(all, FindingStatus.NOT_AFFECTED)).containsExactly(assessedFirst, assessedSecond);
        assertThat(ReportFindings.withStatus(all, FindingStatus.PENDING_REVIEW)).containsExactly(pending);
        assertThat(ReportFindings.withStatus(List.of(), FindingStatus.ACTIVE)).isEmpty();
    }

    @Test
    void keepsTheFiveMostSevereVulnerabilitiesAndEverythingElse() {
        List<Finding> all = new ArrayList<>();
        all.add(finding("CVE-1", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE));
        for (int i = 1; i <= 7; i++) {
            all.add(finding("V-" + i, FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE));
        }
        all.add(finding("V-assessed", FindingKind.VULNERABILITY, Severity.CRITICAL, FindingStatus.NOT_AFFECTED));

        assertThat(ReportFindings.forReport(all)).extracting(Finding::id)
                .containsExactly("CVE-1", "V-1", "V-2", "V-3", "V-4", "V-5", "V-assessed");
    }

    @Test
    void countsUnresolvedVulnerabilitiesBySeverity() {
        List<Finding> all = List.of(
                finding("V-1", FindingKind.VULNERABILITY, Severity.CRITICAL, FindingStatus.ACTIVE),
                finding("V-2", FindingKind.VULNERABILITY, Severity.UNKNOWN, FindingStatus.PENDING_REVIEW),
                finding("V-3", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.NOT_AFFECTED),
                finding("CVE-1", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE));

        assertThat(ReportFindings.vulnerabilityCounts(all)).containsExactly(
                Map.entry("critical", 1), Map.entry("high", 0), Map.entry("medium", 0),
                Map.entry("low", 0), Map.entry("unknown", 1));
    }

    @Test
    void knowsWhichEndOfLifeFindingsArePast() {
        assertThat(ReportFindings.isPastEndOfLife(finding("eol:a@1", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE)))
                .isTrue();
        assertThat(ReportFindings.isPastEndOfLife(finding("eol:a@2", FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE)))
                .isFalse();
        assertThat(ReportFindings.isPastEndOfLife(finding("V-1", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE)))
                .isFalse();
    }

    @Test
    void neverCutsAssessedFindings() {
        List<Finding> all = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            all.add(finding("CVE-2026-000" + i, FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE));
        }
        Finding pending = finding("CVE-2026-9999", FindingKind.VULNERABILITY, Severity.LOW,
                FindingStatus.PENDING_REVIEW);
        all.add(pending);

        List<Finding> shown = ReportFindings.forReport(all);

        assertThat(shown).hasSize(6).contains(pending);
        assertThat(shown.stream().filter(f -> f.status() == FindingStatus.ACTIVE)).hasSize(5);
    }

    @Test
    void ordersFindingsByKindSeverityIdAndPackage() {
        Finding exploitedB = finding("CVE-2", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE);
        Finding exploitedA = finding("CVE-1", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.NOT_AFFECTED);
        Finding eolPast = finding("eol:x@1", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE);
        Finding eolSoon = finding("eol:x@2", FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE);
        Finding quality = new Finding("quality:filename", FindingKind.QUALITY, Severity.LOW, FindingStatus.ACTIVE,
                null, Map.of(), Fix.investigate(), docsUrl(FindingKind.QUALITY));
        Finding disclosure = new Finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of(), Fix.investigate(), docsUrl(FindingKind.DISCLOSURE));
        Finding vulnNoPurl = new Finding("V-1", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef(null, "c", "1"), Map.of(), Fix.investigate(), docsUrl(FindingKind.VULNERABILITY));
        Finding vulnA = finding("V-1", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE); // pkg:npm/a@1
        Finding vulnB = new Finding("V-1", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef("pkg:npm/b@1", "b", "1"), Map.of(), Fix.investigate(),
                docsUrl(FindingKind.VULNERABILITY));
        Finding vulnUnknown = finding("V-0", FindingKind.VULNERABILITY, Severity.UNKNOWN, FindingStatus.ACTIVE);
        List<Finding> all = new ArrayList<>(List.of(vulnUnknown, vulnB, disclosure, exploitedB, eolSoon, quality,
                vulnA, exploitedA, vulnNoPurl, eolPast));

        all.sort(ReportFindings.ORDER);

        // Kind, then severity (critical first, unknown last), then ID, then package URL with none first; the
        // status does not count.
        assertThat(all).containsExactly(exploitedA, exploitedB, eolPast, eolSoon, quality, disclosure, vulnNoPurl,
                vulnA, vulnB, vulnUnknown);
    }

    @Test
    void unresolvedFindingsAreThoseOfOneKindNotAssessedAsNotAffected() {
        Finding active = finding("CVE-1", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE);
        Finding pending = finding("CVE-2", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.PENDING_REVIEW);
        Finding notAffected = finding("CVE-3", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.NOT_AFFECTED);
        Finding otherKind = finding("V-1", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE);

        assertThat(ReportFindings.unresolved(List.of(active, otherKind, notAffected, pending), FindingKind.EXPLOITED))
                .containsExactly(active, pending);
        assertThat(ReportFindings.unresolved(List.of(otherKind), FindingKind.EXPLOITED)).isEmpty();
    }

    @Test
    void notesEscapeOnlyTheOutsideValues() {
        Finding f = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
                FindingStatus.PENDING_REVIEW, null, Map.of("kevDateAdded", "2021-12-10", "knownRansomwareUse", true,
                        "euvdId", "EUVD-2021-1", "assessmentExpired", "2026-10-01"), Fix.investigate(),
                docsUrl(FindingKind.EXPLOITED));

        assertThat(ReportFindings.exploitedNotes(f, value -> "<" + value + ">")).containsExactly(
                "on CISA's exploited list since <2021-12-10>", "used in ransomware",
                "also listed by ENISA as <EUVD-2021-1>", "pending human review", "assessment expired on <2026-10-01>");
        assertThat(ReportFindings.statusNotes(f, value -> "<" + value + ">"))
                .containsExactly("pending human review", "assessment expired on <2026-10-01>");
        assertThat(ReportFindings.exploitedNotes(
                finding("CVE-1", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE), value -> value))
                .isEmpty();
    }

    private static Finding assessed(FindingStatus status, Map<String, Object> assessment, Object problem) {
        Map<String, Object> details = new java.util.LinkedHashMap<>();
        details.put("assessment", assessment);
        if (problem != null) {
            details.put("assessmentProblem", problem);
        }
        return new Finding("CVE-1", FindingKind.VULNERABILITY, Severity.HIGH, status, null, details,
                Fix.investigate(), docsUrl(FindingKind.VULNERABILITY));
    }

    @Test
    void assessmentSuffixDescribesAnApprovedAssessment() {
        Finding f = assessed(FindingStatus.NOT_AFFECTED, Map.of("justification", "component_not_present",
                "approvedBy", "Jane", "approvedOn", "2026-11-01", "expires", "2027-05-01"), null);

        assertThat(ReportFindings.assessmentSuffix(f, s -> s, false))
                .isEqualTo(": component_not_present (approved by Jane on 2026-11-01; expires 2027-05-01)");
        assertThat(ReportFindings.assessmentSuffix(f, s -> "<" + s + ">", true)).isEqualTo(
                ": <component_not_present> (approved by <Jane> on <2026-11-01>; expires <2027-05-01>)");
    }

    @Test
    void assessmentSuffixToleratesAnApprovalWithoutADateOrJustification() {
        Finding f = assessed(FindingStatus.NOT_AFFECTED, Map.of("approvedBy", "Jane"), null);

        assertThat(ReportFindings.assessmentSuffix(f, s -> s, false)).isEqualTo(" (approved by Jane)");
    }

    @Test
    void assessmentSuffixDescribesAPendingAssessmentWithAndWithoutTheLabel() {
        Finding f = assessed(FindingStatus.PENDING_REVIEW,
                Map.of("justification", "component_not_present", "assessedBy", "agent"), "approvedBy is empty");

        assertThat(ReportFindings.assessmentSuffix(f, s -> s, false)).isEqualTo(
                ": component_not_present (proposed by agent; needs approvedBy from a person; approvedBy is empty)");
        assertThat(ReportFindings.assessmentSuffix(f, s -> s, true)).isEqualTo(": component_not_present "
                + "(pending human review; proposed by agent; needs approvedBy from a person; approvedBy is empty)");
        assertThat(ReportFindings.assessmentSuffix(assessed(FindingStatus.PENDING_REVIEW, Map.of(), null),
                s -> s, false)).isEqualTo(" (needs approvedBy from a person)");
    }

    @Test
    void countsOnlyActiveVulnerabilitiesForTheWriters() {
        // The summary counts the pending CVE-2020-8203 too; the writers count it under its own heading.
        assertThat(ReportFindings.activeVulnerabilityCounts(SampleReports.withActiveAndPendingVulnerability()))
                .containsExactly(Map.entry("high", 1));
        assertThat(ReportFindings.activeVulnerabilityCounts(SampleReports.assessed())).isEmpty();
        // No severity whose count is 0, and the summary's order.
        assertThat(ReportFindings.activeVulnerabilityCounts(SampleReports.withVulnerabilities())).containsExactly(
                Map.entry("critical", 1), Map.entry("high", 2), Map.entry("medium", 3), Map.entry("unknown", 1));
        // No OSV answer, no counts.
        assertThat(ReportFindings.activeVulnerabilityCounts(SampleReports.incomplete())).isNull();
    }

    @Test
    void neverTrimsAKnownMaliciousPackageAndDoesNotCountItAmongTheFive() {
        List<Finding> all = new ArrayList<>();
        all.add(SampleReports.maliciousFinding());
        for (int i = 1; i <= 6; i++) {
            all.add(new Finding("CVE-2099-000" + i, FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE,
                    null, Map.of(), Fix.investigate(), "https://docs.witnyx.dev/findings/vulnerability"));
        }

        List<Finding> kept = ReportFindings.forReport(all);

        assertThat(kept).hasSize(1 + ReportFindings.VULNERABILITIES_SHOWN);
        assertThat(kept.getFirst().id()).isEqualTo("MAL-2025-20690");
        assertThat(ReportFindings.isMalicious(kept.getFirst())).isTrue();
        assertThat(ReportFindings.isMalicious(kept.get(1))).isFalse();
    }

    @Test
    void anAssessmentThatExpiresSoonSaysSoInItsSuffix() {
        Map<String, Object> details = Map.of("assessmentExpiring", "2026-12-01", "assessment",
                Map.of("justification", "component_not_present", "approvedBy", "Jane", "approvedOn", "2026-11-01",
                        "expires", "2026-12-01"));
        Finding f = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.NOT_AFFECTED,
                null, details, Fix.investigate(), "https://docs.witnyx.dev/findings/exploited");

        assertThat(ReportFindings.assessmentSuffix(f, s -> s, false))
                .isEqualTo(": component_not_present (approved by Jane on 2026-11-01; expires 2026-12-01, within 30 days)");
    }
}
