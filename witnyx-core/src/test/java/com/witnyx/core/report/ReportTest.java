package com.witnyx.core.report;

import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.TestFindings;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Which next actions a report links to each finding (issue #9). */
class ReportTest {

    private static Finding finding(String id, String purl, String name) {
        return new Finding(id, FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE,
                new ComponentRef(purl, name, "1"), Map.of(), Fix.investigate(),
                TestFindings.docsUrl(FindingKind.EXPLOITED));
    }

    private static Report withActions(Report report, List<String> actions,
                                      Map<Report.FindingKey, List<String>> byFinding) {
        return new Report(report.schema(), report.tool(), report.checkedAt(), report.caller(), report.product(),
                report.sbom(), report.result(), report.summary(), report.quality(), report.disclosure(),
                report.findings(), report.dataSources(), actions, report.regulatoryNote(), report.agentNotes(),
                report.supportPeriod(), report.repoDir(), byFinding);
    }

    /**
     * A finding's actions are the ones the check linked to its ID and component, not the ones whose text names them:
     * two components named "to" in different ecosystems keep their own, and a word in an action matches nothing
     * (audit 2026-12-02).
     */
    @Test
    void aFindingsActionsAreTheOnesLinkedToItsIdAndComponent() {
        Finding npm = finding("CVE-1", "pkg:npm/to@1", "to");
        Finding pypi = finding("CVE-1", "pkg:pypi/to@1", "to");
        Finding other = finding("CVE-2", "pkg:npm/to@1", "to");
        Finding contact = new Finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of(), Fix.investigate(), TestFindings.docsUrl(FindingKind.DISCLOSURE));
        List<String> actions = List.of("Upgrade to to 2.0.0 in package.json (CVE-1)",
                "Upgrade to to 3.0.0 in requirements.txt (CVE-1)",
                "Add a security contact (email address or URL) to SECURITY.md");

        Report report = withActions(SampleReports.failing(), actions, Map.of(
                Report.FindingKey.of(npm), List.of(actions.get(0)),
                Report.FindingKey.of(pypi), List.of(actions.get(1)),
                Report.FindingKey.of(contact), List.of(actions.get(2))));

        assertThat(report.nextActionsAbout(npm)).containsExactly("Upgrade to to 2.0.0 in package.json (CVE-1)");
        assertThat(report.nextActionsAbout(pypi)).containsExactly("Upgrade to to 3.0.0 in requirements.txt (CVE-1)");
        assertThat(report.nextActionsAbout(other)).isEmpty();
        assertThat(report.nextActionsAbout(contact))
                .containsExactly("Add a security contact (email address or URL) to SECURITY.md");
    }

    /** The link serves explain_finding only: the JSON report is unchanged, and a report made without one links none. */
    @Test
    void theLinkIsNotPartOfTheJsonReport() {
        Report plain = SampleReports.failing();
        Finding first = plain.findings().getFirst();
        Report linked = withActions(plain, plain.nextActions(),
                Map.of(Report.FindingKey.of(first), plain.nextActions()));

        assertThat(new JsonReportWriter().write(linked)).isEqualTo(new JsonReportWriter().write(plain));
        assertThat(linked.nextActionsAbout(first)).containsExactlyElementsOf(plain.nextActions());
        assertThat(plain.nextActionsAbout(first)).isEmpty();
    }
}
