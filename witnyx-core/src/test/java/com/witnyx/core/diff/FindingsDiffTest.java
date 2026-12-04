package com.witnyx.core.diff;

import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Severity;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.witnyx.core.diff.DiffFixtures.exploited;
import static com.witnyx.core.diff.DiffFixtures.finding;
import static com.witnyx.core.diff.DiffFixtures.malicious;
import static com.witnyx.core.diff.DiffFixtures.newReport;
import static com.witnyx.core.diff.DiffFixtures.oldReport;
import static com.witnyx.core.diff.DiffFixtures.vulnerability;
import static com.witnyx.core.diff.DiffFixtures.withStatus;
import static org.assertj.core.api.Assertions.assertThat;

class FindingsDiffTest {

    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

    @Test
    void findingsOfEveryKindThatIsListedInFullAreNewOrGone() {
        Finding exploited = exploited("CVE-2021-44228", LOG4J);
        Finding eol = finding("eol:spring-framework@5.3", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                "pkg:maven/org.springframework/spring-core@5.3.39");
        Finding quality = finding("quality:eu-minimum", FindingKind.QUALITY, Severity.HIGH, FindingStatus.ACTIVE,
                null);
        Finding disclosure = finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null);

        FindingsDiff diff = FindingsDiff.of(oldReport(List.of(eol, disclosure)),
                newReport(List.of(exploited, quality, disclosure)));

        assertThat(diff.newFindings()).extracting(ReportFinding::id)
                .containsExactly("CVE-2021-44228", "quality:eu-minimum");
        assertThat(diff.gone()).extracting(ReportFinding::id).containsExactly("eol:spring-framework@5.3");
        assertThat(diff.statusChanged()).isEmpty();
        assertThat(diff.isEmpty()).isFalse();
    }

    @Test
    void anAssessmentIsAChangeOfStatus() {
        Finding active = exploited("CVE-2021-44228", LOG4J);

        FindingsDiff diff = FindingsDiff.of(oldReport(List.of(active)),
                newReport(List.of(withStatus(active, FindingStatus.NOT_AFFECTED))));

        assertThat(diff.newFindings()).isEmpty();
        assertThat(diff.gone()).isEmpty();
        assertThat(diff.statusChanged()).singleElement().satisfies(change -> {
            assertThat(change.older().status()).isEqualTo("active");
            assertThat(change.newer().status()).isEqualTo("not_affected");
            assertThat(change.newer().id()).isEqualTo("CVE-2021-44228");
        });
    }

    @Test
    void aFindingThatStaysAfterAnUpgradeIsNeitherNewNorGone() {
        FindingsDiff diff = FindingsDiff.of(oldReport(List.of(exploited("CVE-2021-45046", LOG4J))),
                newReport(List.of(exploited("CVE-2021-45046",
                        "pkg:maven/org.apache.logging.log4j/log4j-core@2.15.0"))));

        assertThat(diff.isEmpty()).isTrue();
    }

    @Test
    void findingsOfOnePackageArePairedByVersionFirst() {
        FindingsDiff diff = FindingsDiff.of(
                oldReport(List.of(exploited("CVE-1", "pkg:npm/lodash@1.0.0"),
                        exploited("CVE-1", "pkg:npm/lodash@2.0.0"))),
                newReport(List.of(exploited("CVE-1", "pkg:npm/lodash@2.0.0"))));

        assertThat(diff.gone()).singleElement().extracting(ReportFinding::version).isEqualTo("1.0.0");
        assertThat(diff.newFindings()).isEmpty();
    }

    @Test
    void aKnownMaliciousPackageIsListed() {
        FindingsDiff diff = FindingsDiff.of(oldReport(List.of()),
                newReport(List.of(malicious("MAL-2025-20690", "pkg:npm/flatmap-stream@0.1.1"))));

        assertThat(diff.newFindings()).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("MAL-2025-20690");
            assertThat(f.malicious()).isTrue();
        });
    }

    @Test
    void otherVulnerabilitiesAreComparedByTheirCountsOnly() {
        List<Finding> old = new ArrayList<>();
        List<Finding> now = new ArrayList<>();
        for (int i = 1; i <= 7; i++) {
            old.add(vulnerability("CVE-2020-" + i, Severity.HIGH, "pkg:npm/a@1"));
            now.add(vulnerability("CVE-2020-" + (i + 3), i <= 2 ? Severity.CRITICAL : Severity.HIGH, "pkg:npm/a@1"));
        }

        FindingsDiff diff = FindingsDiff.of(oldReport(old), newReport(now));

        assertThat(diff.newFindings()).isEmpty();
        assertThat(diff.gone()).isEmpty();
        assertThat(diff.oldVulnerabilities()).containsEntry("high", 7).containsEntry("critical", 0);
        assertThat(diff.newVulnerabilities()).containsEntry("high", 5).containsEntry("critical", 2);
        assertThat(diff.isEmpty()).isFalse();
    }

    @Test
    void anOtherVulnerabilityThatBothReportsListCanChangeStatus() {
        Finding active = vulnerability("CVE-2020-1", Severity.HIGH, "pkg:npm/a@1");

        FindingsDiff diff = FindingsDiff.of(oldReport(List.of(active)),
                newReport(List.of(withStatus(active, FindingStatus.PENDING_REVIEW))));

        assertThat(diff.statusChanged()).singleElement()
                .satisfies(c -> assertThat(c.newer().status()).isEqualTo("pending_review"));
        assertThat(diff.newPendingReview()).isEqualTo(1);
        assertThat(diff.oldPendingReview()).isZero();
    }

    @Test
    void theAssessedCountsAreKept() {
        Finding assessed = withStatus(exploited("CVE-1", "pkg:npm/a@1"), FindingStatus.NOT_AFFECTED);

        FindingsDiff diff = FindingsDiff.of(oldReport(List.of(assessed)), newReport(List.of(assessed)));

        assertThat(diff.oldNotAffected()).isEqualTo(1);
        assertThat(diff.newNotAffected()).isEqualTo(1);
        assertThat(diff.isEmpty()).isTrue();
    }

    @Test
    void theListsAreInTheReportsOrder() {
        FindingsDiff diff = FindingsDiff.of(oldReport(List.of()), newReport(List.of(
                finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM, FindingStatus.ACTIVE, null),
                exploited("CVE-2", "pkg:npm/b@1"),
                exploited("CVE-1", "pkg:npm/b@1"))));

        assertThat(diff.newFindings()).extracting(ReportFinding::id)
                .containsExactly("CVE-1", "CVE-2", "disclosure:security-md");
    }

    @Test
    void unknownCountsStayUnknown() {
        ReportFile incomplete = DiffFixtures.reportFile("r.json", DiffFixtures.report("1", DiffFixtures.OLD_CHECKED_AT,
                DiffFixtures.incomplete(), null, List.of()));

        FindingsDiff diff = FindingsDiff.of(incomplete, newReport(List.of()));

        assertThat(diff.oldVulnerabilities()).isNull();
        assertThat(diff.newVulnerabilities()).isEqualTo(Map.of("critical", 0, "high", 0, "medium", 0, "low", 0,
                "unknown", 0));
    }
}
