package com.witnyx.core.report;

import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.witnyx.core.report.ReportHeadline.Kind.FAIL;
import static com.witnyx.core.report.ReportHeadline.Kind.INCOMPLETE;
import static com.witnyx.core.report.ReportHeadline.Kind.PASS;
import static com.witnyx.core.report.ReportHeadline.Kind.WARN;
import static org.assertj.core.api.Assertions.assertThat;

class ReportHeadlineTest {

    private static ReportHeadline line(ReportHeadline.Kind kind, String text) {
        return new ReportHeadline(kind, text);
    }

    @Test
    void anExploitedFailureCountsTheFindings() {
        assertThat(ReportHeadline.of(SampleReports.failing()))
                .containsExactly(line(FAIL, "1 actively exploited vulnerability — build failed"));
    }

    @Test
    void usesThePluralForSeveralExploitedVulnerabilities() {
        Report base = SampleReports.failing();
        Finding first = base.findings().getFirst();
        Finding second = new Finding("CVE-2021-45046", first.kind(), first.severity(), first.status(),
                first.component(), first.details(), first.fix(), first.docsUrl());

        assertThat(ReportHeadline.of(SampleReports.withFindings(base, List.of(first, second))))
                .containsExactly(line(FAIL, "2 actively exploited vulnerabilities — build failed"));
    }

    @Test
    void aPendingReviewStillCountsAsExploited() {
        assertThat(ReportHeadline.of(SampleReports.pendingReview()))
                .containsExactly(line(FAIL, "1 actively exploited vulnerability — build failed"));
    }

    @Test
    void anotherRuleFailingNamesTheRules() {
        assertThat(ReportHeadline.of(SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:80")))
                .containsExactly(line(FAIL, "Build failed: --fail-on quality:80"));
        assertThat(ReportHeadline.of(SampleReports.withEndOfLife()))
                .containsExactly(line(FAIL, "Build failed: --fail-on eol"));
    }

    @Test
    void warnsAboutExploitedVulnerabilitiesWhenAnotherRuleFailedTheBuild() {
        Report report = SampleReports.withResult(SampleReports.failing(),
                new Result(Result.FAIL, true, List.of("eol"), List.of("eol"), 1));

        assertThat(ReportHeadline.of(report)).containsExactly(
                line(FAIL, "Build failed: --fail-on eol"),
                line(WARN, "1 actively exploited vulnerability"));
    }

    @Test
    void warnsWithoutFailingWhenNoRuleTriggered() {
        Report report = SampleReports.withResult(SampleReports.failing(),
                new Result(Result.PASS, true, List.of("none"), List.of(), 0));

        assertThat(ReportHeadline.of(report)).containsExactly(line(WARN, "1 actively exploited vulnerability"));
    }

    @Test
    void aFailedRunCanAlsoBeIncomplete() {
        Report report = SampleReports.withResult(SampleReports.failing(),
                new Result(Result.FAIL, false, List.of("exploited"), List.of("exploited"), 1));

        // The sample's sources are all "ok", so there is no reason to name; one component was not checked.
        assertThat(ReportHeadline.of(report)).containsExactly(
                line(FAIL, "1 actively exploited vulnerability — build failed"),
                line(INCOMPLETE, "1 component not checked"));
    }

    @Test
    void anIncompleteRunWithExploitedFindingsWarnsAndSaysItIsIncomplete() {
        Report report = SampleReports.withResult(SampleReports.failing(),
                new Result(Result.INCOMPLETE, false, List.of("none"), List.of(), 0));

        assertThat(ReportHeadline.of(report)).containsExactly(
                line(WARN, "1 actively exploited vulnerability"),
                line(INCOMPLETE, "1 component not checked"));
    }

    @Test
    void anIncompleteRunNamesOnlyTheRequiredSourcesThatFailed() {
        assertThat(ReportHeadline.of(SampleReports.incomplete()))
                .containsExactly(line(INCOMPLETE, "3 components not checked (osv: HTTP 503 from api.osv.dev)"));
        assertThat(ReportHeadline.of(SampleReports.incompleteWithEnisaDown()))
                .containsExactly(line(INCOMPLETE, "3 components not checked (osv: HTTP 503 from api.osv.dev)"));
        assertThat(ReportHeadline.of(SampleReports.incompleteWithoutMessage()))
                .containsExactly(line(INCOMPLETE, "3 components not checked (osv)"));
    }

    @Test
    void passesOnlyWhenCompleteWithoutUnresolvedExploitedFindings() {
        assertThat(ReportHeadline.of(SampleReports.passing()))
                .containsExactly(line(PASS, "No actively exploited vulnerabilities found"));
        assertThat(ReportHeadline.of(SampleReports.assessed()))
                .containsExactly(line(PASS, "No actively exploited vulnerabilities, apart from 1 assessed as not affected"));
    }

    @Test
    void neverPassesAnIncompleteRun() {
        for (Report report : List.of(SampleReports.incomplete(), SampleReports.incompleteWithEnisaDown(),
                SampleReports.incompleteWithoutMessage(), SampleReports.hostile())) {
            assertThat(ReportHeadline.of(report)).extracting(ReportHeadline::kind).doesNotContain(PASS);
        }
    }

    @Test
    void exposesTheIncompletePartsForOtherWriters() {
        assertThat(ReportHeadline.incompleteReasons(SampleReports.incompleteWithEnisaDown()))
                .containsExactly("osv: HTTP 503 from api.osv.dev");
        assertThat(ReportHeadline.incompleteReasons(SampleReports.passing())).isEmpty();
        assertThat(ReportHeadline.notCheckedText(1)).isEqualTo("1 component not checked");
        assertThat(ReportHeadline.notCheckedText(3)).isEqualTo("3 components not checked");
    }

    @Test
    void aMaliciousPackageFailureNamesIt() {
        assertThat(ReportHeadline.of(SampleReports.malicious()))
                .containsExactly(line(FAIL, "1 known malicious package — build failed"));
    }

    @Test
    void namesMaliciousPackagesBeforeExploitedVulnerabilities() {
        Report base = SampleReports.failing();
        Report both = SampleReports.withFindings(base,
                List.of(base.findings().getFirst(), SampleReports.maliciousFinding(), SampleReports.maliciousFinding()));

        assertThat(ReportHeadline.of(both)).containsExactly(
                line(FAIL, "2 known malicious packages and 1 actively exploited vulnerability — build failed"));
    }

    @Test
    void warnsAboutAMaliciousPackageWhenNoRuleTriggered() {
        Report report = SampleReports.withResult(SampleReports.malicious(),
                new Result(Result.PASS, true, List.of("none"), List.of(), 0));

        assertThat(ReportHeadline.of(report)).containsExactly(line(WARN, "1 known malicious package"));
    }
}
