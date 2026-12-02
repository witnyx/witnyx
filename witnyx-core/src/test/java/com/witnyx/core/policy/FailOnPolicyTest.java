package com.witnyx.core.policy;

import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Severity;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.witnyx.core.testing.TestFindings.finding;
import static org.assertj.core.api.Assertions.assertThat;

class FailOnPolicyTest {

    private static final Finding EXPLOITED = finding(FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE);
    private static final Finding CRITICAL_VULN = finding(FindingKind.VULNERABILITY, Severity.CRITICAL, FindingStatus.ACTIVE);
    private static final Finding HIGH_VULN = finding(FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE);
    private static final Finding MEDIUM_VULN = finding(FindingKind.VULNERABILITY, Severity.MEDIUM, FindingStatus.ACTIVE);
    private static final Finding PAST_EOL = finding(FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE);
    private static final Finding EOL_SOON = finding(FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE);

    @Test
    void exploitedTriggersOnlyOnExploitedFindings() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED), List.of(CRITICAL_VULN))).isEmpty();
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED), List.of(EXPLOITED))).containsExactly("exploited");
    }

    @Test
    void criticalTriggersOnCriticalVulnerabilitiesIncludingExploitedOnes() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.CRITICAL), List.of(HIGH_VULN))).isEmpty();
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.CRITICAL), List.of(CRITICAL_VULN))).containsExactly("critical");
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.CRITICAL), List.of(EXPLOITED))).containsExactly("critical");
    }

    @Test
    void highTriggersOnHighOrCritical() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.HIGH), List.of(MEDIUM_VULN))).isEmpty();
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.HIGH), List.of(HIGH_VULN))).containsExactly("high");
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.HIGH), List.of(CRITICAL_VULN))).containsExactly("high");
    }

    @Test
    void eolTriggersOnlyOnComponentsPastEndOfLife() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EOL), List.of(EOL_SOON))).isEmpty();
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EOL), List.of(PAST_EOL))).containsExactly("eol");
    }

    @Test
    void noneNeverTriggers() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.NONE), List.of(EXPLOITED, PAST_EOL),
                new QualityVerdict(false, 0))).isEmpty();
    }

    @Test
    void notAffectedFindingsNeverTriggerButPendingReviewOnesDo() {
        Finding assessed = finding(FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.NOT_AFFECTED);
        Finding pending = finding(FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.PENDING_REVIEW);

        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED, FailOnRule.CRITICAL), List.of(assessed))).isEmpty();
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED), List.of(pending))).containsExactly("exploited");
    }

    @Test
    void listsTriggeredRulesInDeclarationOrder() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.quality(80), FailOnRule.EOL, FailOnRule.EXPLOITED, FailOnRule.HIGH),
                List.of(PAST_EOL, EXPLOITED), new QualityVerdict(true, 40)))
                .containsExactly("exploited", "high", "eol", "quality:80");
    }

    @Test
    void triggersNothingWithoutFindingsOrAQualityResult() {
        Set<FailOnRule> all = Set.of(FailOnRule.EXPLOITED, FailOnRule.CRITICAL, FailOnRule.HIGH, FailOnRule.EOL,
                FailOnRule.quality(80), FailOnRule.NONE);
        assertThat(FailOnPolicy.evaluate(all, List.of())).isEmpty();
        assertThat(FailOnPolicy.evaluate(all, List.of(), null)).isEmpty();
    }

    @Test
    void qualityTriggersWhenTheScoreIsBelowTheMinimum() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.quality(80)), List.of(), new QualityVerdict(true, 64)))
                .containsExactly("quality:80");
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.quality(64)), List.of(), new QualityVerdict(true, 64)))
                .isEmpty();
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.quality(0)), List.of(), new QualityVerdict(true, 0)))
                .isEmpty();
    }

    @Test
    void qualityTriggersWhenTheEuLegalMinimumFailsWhateverTheScore() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.quality(0)), List.of(), new QualityVerdict(false, 100)))
                .containsExactly("quality:0");
    }

    @Test
    void qualityIgnoresFindings() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.quality(80)), List.of(EXPLOITED, PAST_EOL),
                new QualityVerdict(true, 90))).isEmpty();
    }

    @Test
    void seesFindingsThatTheReportTrims() {
        // 2A ruling 7: --fail-on is evaluated on every finding, before the report keeps five vulnerabilities.
        List<Finding> findings = new ArrayList<>(Collections.nCopies(5, MEDIUM_VULN));
        findings.add(HIGH_VULN);

        assertThat(ReportFindings.forReport(findings)).hasSize(5).doesNotContain(HIGH_VULN);
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.HIGH), findings)).containsExactly("high");
    }

    private static final Finding MALICIOUS = new Finding("MAL-2025-20690", FindingKind.VULNERABILITY, Severity.CRITICAL,
            FindingStatus.ACTIVE, null, Map.of("malicious", true), Fix.investigate(),
            "https://docs.witnyx.dev/findings/vulnerability");

    @Test
    void exploitedAlsoTriggersOnAKnownMaliciousPackage() {
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED), List.of(MALICIOUS))).containsExactly("exploited");
    }

    @Test
    void aMaliciousPackageAssessedAsNotAffectedDoesNotTrigger() {
        Finding assessed = new Finding(MALICIOUS.id(), MALICIOUS.kind(), MALICIOUS.severity(), FindingStatus.NOT_AFFECTED,
                MALICIOUS.component(), MALICIOUS.details(), MALICIOUS.fix(), MALICIOUS.docsUrl());
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED), List.of(assessed))).isEmpty();
    }

    @Test
    void aMarkerOnAnotherKindDoesNotTrigger() {
        Finding eol = new Finding("x", FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE, null,
                Map.of("malicious", true), Fix.investigate(), "https://docs.witnyx.dev/x");
        assertThat(FailOnPolicy.evaluate(Set.of(FailOnRule.EXPLOITED), List.of(eol))).isEmpty();
    }
}
