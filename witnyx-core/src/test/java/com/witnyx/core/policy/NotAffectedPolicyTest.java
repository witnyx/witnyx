package com.witnyx.core.policy;

import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;
import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class NotAffectedPolicyTest {

    private static final LocalDate TODAY = LocalDate.parse("2026-11-14");
    private static final String JANE = "Jane Doe <jane@example.com>";
    private static final String LOG4J_ANY = "pkg:maven/org.apache.logging.log4j/log4j-core";

    private static final Finding LOG4SHELL = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
            FindingStatus.ACTIVE,
            new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    "org.apache.logging.log4j:log4j-core", "2.14.1"),
            Map.of("osvId", "GHSA-jfh8-c2jp-5v3q", "aliases", List.of("GHSA-jfh8-c2jp-5v3q")),
            new Fix("upgrade", "2.15.0", List.of()), "https://docs.witnyx.dev/findings/exploited");

    private static NotAffectedEntry approved(String id, String purl, String expires) {
        return new NotAffectedEntry(id, Purl.parse(purl), "vulnerable_code_not_in_execute_path", "Never called.",
                "claude-code (agent)", JANE, LocalDate.parse("2026-11-01"), LocalDate.parse(expires));
    }

    private static NotAffectedEntry pending(String id, String purl) {
        return new NotAffectedEntry(id, Purl.parse(purl), "component_not_present", null, null, null, null,
                LocalDate.parse("2027-05-01"));
    }

    private static Finding apply(Finding finding, NotAffectedEntry... entries) {
        return NotAffectedPolicy.apply(List.of(finding), List.of(entries), TODAY).getFirst();
    }

    @Test
    void aFindingBuiltWithoutDetailsIsStillAssessed() {
        // Finding turns null details into an empty map, so the policy never sees null (Plan 2B follow-up).
        Finding bare = new Finding(LOG4SHELL.id(), LOG4SHELL.kind(), LOG4SHELL.severity(), LOG4SHELL.status(),
                LOG4SHELL.component(), null, LOG4SHELL.fix(), LOG4SHELL.docsUrl());

        Finding f = apply(bare, approved("CVE-2021-44228", LOG4J_ANY, "2027-05-01"));

        assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(f.details()).containsKey("assessment");
    }

    @Test
    void anApprovedEntryMarksTheFindingNotAffectedAndKeepsTheEvidence() {
        Finding f = apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2027-05-01"));

        assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(f.id()).isEqualTo(LOG4SHELL.id());
        assertThat(f.fix()).isEqualTo(LOG4SHELL.fix());
        assertThat(f.details()).containsEntry("osvId", "GHSA-jfh8-c2jp-5v3q");
        @SuppressWarnings("unchecked")
        Map<String, Object> assessment = (Map<String, Object>) f.details().get("assessment");
        assertThat(assessment).isEqualTo(Map.of(
                "justification", "vulnerable_code_not_in_execute_path",
                "note", "Never called.",
                "assessedBy", "claude-code (agent)",
                "approvedBy", JANE,
                "approvedOn", "2026-11-01",
                "expires", "2027-05-01"));
        assertThat(assessment.keySet()).containsExactly("justification", "note", "assessedBy", "approvedBy",
                "approvedOn", "expires");
    }

    @Test
    void anEntryWithoutApprovalIsPendingReviewAndLeavesOutEmptyFields() {
        Finding f = apply(LOG4SHELL, pending("CVE-2021-44228", LOG4J_ANY));

        assertThat(f.status()).isEqualTo(FindingStatus.PENDING_REVIEW);
        assertThat(f.details().get("assessment"))
                .isEqualTo(Map.of("justification", "component_not_present", "expires", "2027-05-01"));
    }

    @Test
    void anExpiredEntryLeavesTheFindingActiveAndSaysSo() {
        Finding f = apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2026-11-13"));

        assertThat(f.status()).isEqualTo(FindingStatus.ACTIVE);
        assertThat(f.details()).containsEntry("assessmentExpired", "2026-11-13").containsKey("assessment");
    }

    @Test
    void anEntryIsValidThroughItsExpiryDay() {
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2026-11-14")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
    }

    @Test
    void matchesAnyIdOfTheFlawIgnoringCase() {
        assertThat(apply(LOG4SHELL, approved("ghsa-jfh8-c2jp-5v3q", LOG4J_ANY, "2027-05-01")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(apply(LOG4SHELL, approved("cve-2021-44228", LOG4J_ANY, "2027-05-01")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(apply(LOG4SHELL, approved("CVE-2021-45046", LOG4J_ANY, "2027-05-01")).status())
                .isEqualTo(FindingStatus.ACTIVE);
    }

    @Test
    void aComponentWithAVersionMatchesOnlyThatVersion() {
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY + "@2.14.1", "2027-05-01")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY + "@2.15.0", "2027-05-01")).status())
                .isEqualTo(FindingStatus.ACTIVE);
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", "pkg:maven/org.apache.logging.log4j/log4j-api",
                "2027-05-01")).status()).isEqualTo(FindingStatus.ACTIVE);
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", "pkg:npm/log4j-core", "2027-05-01")).status())
                .isEqualTo(FindingStatus.ACTIVE);
    }

    @Test
    void theDistroAndEpochQualifiersOfAnEntryDoNotChangeWhatItMatches() {
        Finding openssl = new Finding("DEBIAN-CVE-2023-5363", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.ACTIVE, new ComponentRef("pkg:deb/debian/openssl@3.0.11-1~deb12u1", "openssl",
                        "3.0.11-1~deb12u1"), Map.of(), new Fix("upgrade", "3.0.11-1~deb12u2", List.of()),
                "https://docs.witnyx.dev/findings/vulnerability");

        assertThat(apply(openssl, approved("DEBIAN-CVE-2023-5363",
                "pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12", "2027-05-01")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(apply(openssl, approved("DEBIAN-CVE-2023-5363",
                "pkg:deb/debian/openssl?distro=debian-13&epoch=1#sub", "2027-05-01")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(apply(openssl, approved("DEBIAN-CVE-2023-5363",
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12", "2027-05-01")).status())
                .isEqualTo(FindingStatus.ACTIVE);
    }

    @Test
    void otherVulnerabilityFindingsCanBeAssessedToo() {
        Finding lodash = new Finding("CVE-2020-8203", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"),
                Map.of("osvId", "GHSA-p6mc-m468-83gw"), Fix.investigate(),
                "https://docs.witnyx.dev/findings/vulnerability");

        assertThat(apply(lodash, approved("CVE-2020-8203", "pkg:npm/lodash", "2027-05-01")).status())
                .isEqualTo(FindingStatus.NOT_AFFECTED);
    }

    @Test
    void onlyVulnerabilityFindingsCanBeAssessed() {
        Finding eol = new Finding("eol:spring-framework@6.0", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "x", "2.14.1"),
                Map.of(), Fix.investigate(), "https://docs.witnyx.dev/findings/eol");
        Finding quality = new Finding("quality:eu-minimum", FindingKind.QUALITY, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of(), new Fix("improve-sbom", null, List.of()),
                "https://docs.witnyx.dev/findings/quality");

        assertThat(NotAffectedPolicy.apply(List.of(eol, quality),
                List.of(approved("eol:spring-framework@6.0", LOG4J_ANY, "2027-05-01")), TODAY))
                .containsExactly(eol, quality);
    }

    @Test
    void theFirstMatchingEntryWins() {
        assertThat(apply(LOG4SHELL, pending("CVE-2021-44228", LOG4J_ANY),
                approved("CVE-2021-44228", LOG4J_ANY, "2027-05-01")).status())
                .isEqualTo(FindingStatus.PENDING_REVIEW);
    }

    @Test
    void withoutEntriesNothingChanges() {
        assertThat(NotAffectedPolicy.apply(List.of(LOG4SHELL), List.of(), TODAY)).containsExactly(LOG4SHELL);
    }

    private static NotAffectedEntry approvedOn(String approvedOn, String expires) {
        return new NotAffectedEntry("CVE-2021-44228", Purl.parse(LOG4J_ANY), "component_not_present", null, null, JANE,
                LocalDate.parse(approvedOn), LocalDate.parse(expires));
    }

    @Test
    void aFutureApprovedOnIsNotYetApproved() {
        Finding f = apply(LOG4SHELL, approvedOn("2030-01-01", "2030-12-31"));

        assertThat(f.status()).isEqualTo(FindingStatus.PENDING_REVIEW);
        assertThat(f.details()).containsEntry("assessmentProblem", "approvedOn 2030-01-01 is in the future")
                .containsKey("assessment").doesNotContainKey("assessmentExpired");
    }

    @Test
    void anEntryApprovedTodayIsApproved() {
        Finding f = apply(LOG4SHELL, approvedOn("2026-11-14", "2027-05-01"));

        assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(f.details()).doesNotContainKey("assessmentProblem");
    }

    @Test
    void anExpiredFutureDatedEntryIsReportedAsExpired() {
        Finding f = apply(LOG4SHELL, approvedOn("2026-11-20", "2026-11-13"));

        assertThat(f.status()).isEqualTo(FindingStatus.ACTIVE);
        assertThat(f.details()).containsEntry("assessmentExpired", "2026-11-13").doesNotContainKey("assessmentProblem");
    }

    @Test
    void anEntryThatExpiresWithinThirtyDaysSaysSo() {
        Finding f = apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2026-12-14")); // 30 days after TODAY

        assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(f.details()).containsEntry("assessmentExpiring", "2026-12-14");
    }

    @Test
    void anEntryThatExpiresOnTheRunDayIsStillValidAndExpiring() {
        Finding f = apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2026-11-14"));

        assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
        assertThat(f.details()).containsEntry("assessmentExpiring", "2026-11-14");
    }

    @Test
    void anEntryWithThirtyOneDaysLeftHasNoWarning() {
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2026-12-15")).details())
                .doesNotContainKey("assessmentExpiring");
    }

    @Test
    void anExpiredEntryIsNotAlsoExpiring() {
        assertThat(apply(LOG4SHELL, approved("CVE-2021-44228", LOG4J_ANY, "2026-11-13")).details())
                .doesNotContainKey("assessmentExpiring");
    }
}
