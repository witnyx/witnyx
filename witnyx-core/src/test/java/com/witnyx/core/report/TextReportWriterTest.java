package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class TextReportWriterTest {

    private final TextReportWriter writer = new TextReportWriter();

    @Test
    void showsAFailingCheck() {
        String text = writer.write(SampleReports.failing());

        assertThat(text)
                .startsWith("Witnyx release security check — my-app 2.4.1")
                .contains("[FAIL] 1 actively exploited vulnerability — build failed")
                .contains("CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 -> upgrade to 2.15.0 "
                        + "(on CISA's exploited list since 2021-12-10; used in ransomware)")
                .contains(RegulatoryNote.TEXT)
                .contains("Checked 2026-11-14T09:12:03Z · 3 components (1 not checked: no package ID or version)");
    }

    @Test
    void showsAPassingCheck() {
        assertThat(writer.write(SampleReports.passing()))
                .contains("[PASS] No actively exploited vulnerabilities found")
                .doesNotContain(RegulatoryNote.TEXT);
    }

    @Test
    void neverShowsAnIncompleteCheckAsPassing() {
        assertThat(writer.write(SampleReports.incomplete()))
                .contains("[INCOMPLETE] 3 components not checked (osv: HTTP 503 from api.osv.dev)")
                .doesNotContain("[PASS]");
    }

    @Test
    void optionalSourcesAreNotReasonsForAnIncompleteCheck() {
        assertThat(writer.write(SampleReports.incompleteWithEnisaDown()))
                .contains("[INCOMPLETE] 3 components not checked (osv: HTTP 503 from api.osv.dev)\n")
                .contains("Note: enisa-euvd: HTTP 503 from euvdservices.enisa.europa.eu; "
                        + "exploited findings are shown without the ENISA tag");
    }

    @Test
    void incompleteLineOmitsMissingMessages() {
        String text = writer.write(SampleReports.incompleteWithoutMessage());

        assertThat(text)
                .contains("[INCOMPLETE] 3 components not checked (osv)")
                .doesNotContain("null")
                .doesNotContain("[PASS]");
    }

    @Test
    void neverUsesTheBareAcronym() {
        assertThat(writer.write(SampleReports.failing())).doesNotContainPattern("\\bCRA\\b");
    }

    @Test
    void outsideTextCannotInjectIntoTheTerminalOrCiLog() {
        String text = writer.write(SampleReports.hostile());

        assertThat(text)
                .doesNotContainPattern("[\\p{Cc}&&[^\\n]]")
                .doesNotContainPattern("[\\u202a-\\u202e\\u2066-\\u2069\\u2028\\u2029]")
                .doesNotContainPattern("(?i)##vso\\[")
                .contains("evil\\u000a[PASS] No actively exploited vulnerabilities found\\u000a::error::forged");
        // Like GitHub's runner, trim every kind of Unicode whitespace (Java's stripLeading keeps U+00A0).
        assertThat(text.lines())
                .noneMatch(line -> line.matches("(?U)[\\s\\p{Z}\\u180e\\u200b\\u2060\\ufeff]*::.*"))
                .noneMatch(line -> line.startsWith("[PASS]"));
    }

    @Test
    void showsAPendingReviewFindingInsteadOfPassing() {
        assertThat(writer.write(SampleReports.pendingReview()))
                .contains("[FAIL] 1 actively exploited vulnerability")
                .doesNotContain("[PASS]");
    }

    @Test
    void notesWhenCachedDataIsUsedBecauseADownloadFailed() {
        assertThat(writer.write(SampleReports.staleKev()))
                .contains("Note: cisa-kev: download failed (HTTP 503 from www.cisa.gov); using the cached copy")
                .contains("[PASS] No actively exploited vulnerabilities found");
    }

    @Test
    void listsOtherKnownVulnerabilitiesWithCounts() {
        String text = writer.write(SampleReports.withVulnerabilities());

        assertThat(text)
                .contains("Other known vulnerabilities: 1 critical · 2 high · 3 medium · 1 unknown\n")
                .contains("  CVE-2099-0001  lodash 4.17.20 (critical) -> upgrade to 4.17.21")
                .contains("  CVE-2099-0003  lodash 4.17.20 (high) -> no fixed version known yet")
                .contains("  (5 most severe shown; Witnyx is not a full vulnerability scanner: "
                        + "https://docs.witnyx.dev/findings/vulnerability)")
                .contains("[PASS] No actively exploited vulnerabilities found");
    }

    @Test
    void saysNothingAboutOtherVulnerabilitiesWhenThereAreNone() {
        assertThat(writer.write(SampleReports.passing())).doesNotContain("Other known vulnerabilities");
        // The only one is pending, and "Pending human review" counts it (Plan 3B ruling 10).
        assertThat(writer.write(SampleReports.assessed())).doesNotContain("Other known vulnerabilities")
                .contains("\nPending human review: 1\n");
    }

    @Test
    void saysWhichRuleFailedTheBuild() {
        assertThat(writer.write(SampleReports.failedOnCritical())).contains("Build failed: --fail-on critical");
        assertThat(writer.write(SampleReports.failing())).contains("[FAIL] 1 actively exploited vulnerability — build failed");
        assertThat(writer.write(SampleReports.passing())).doesNotContain("Build failed");
    }

    @Test
    void saysTheFailedRuleOnlyInTheHeadlineNotAgainAtTheEnd() {
        assertThat(writer.write(SampleReports.failing())).doesNotContain("Build failed:");
        for (Report report : List.of(SampleReports.failedOnCritical(),
                SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:80"))) {
            String text = writer.write(report);

            assertThat(text.split("Build failed:", -1)).hasSize(2);
            assertThat(text).contains("[FAIL] Build failed: --fail-on ");
        }
    }

    @Test
    void showsTheEnisaTag() {
        assertThat(writer.write(SampleReports.failingWithEnisa())).contains(
                "(on CISA's exploited list since 2021-12-10; used in ransomware; also listed by ENISA as EUVD-2021-34768)");
    }

    @Test
    void notesWhenAnOptionalSourceIsUnavailable() {
        assertThat(writer.write(SampleReports.enisaDown()))
                .contains("Note: enisa-euvd: HTTP 503 from euvdservices.enisa.europa.eu; "
                        + "exploited findings are shown without the ENISA tag")
                .contains("[PASS] No actively exploited vulnerabilities found");
    }

    @Test
    void listsComponentsPastOrNearEndOfLife() {
        assertThat(writer.write(SampleReports.withEndOfLife()))
                .contains("[FAIL] 1 component past end of life")
                .contains("  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 "
                        + "(org.springframework:spring-core 6.0.23)")
                .contains("[INFO] 1 component reaches end of life within 90 days")
                .contains("  Example Framework 3 reaches end of life on 2027-01-31 (com.example:example-core 3.2.1)")
                .contains("Build failed: --fail-on eol");
    }

    @Test
    void saysWhenTheEndOfLifeDateOrAnUpgradeTargetIsUnknown() {
        assertThat(writer.write(SampleReports.withUndatedEndOfLife()))
                .contains("[WARN] 1 component past end of life")
                .contains("  Legacy Framework 1 is past end of life (date not published)"
                        + " -> no supported release listed (com.example:legacy-core 1.9)");
    }

    @Test
    void showsSbomQuality() {
        String text = writer.write(SampleReports.withQuality(SampleReports.minimalQuality()));

        assertThat(text).contains(String.join("\n",
                "",
                "SBOM quality",
                "  EU legal minimum: pass",
                "  Completeness: 21% against bsi-tr-03183-2@2.1.0 (9 of 42 required values filled)",
                "  SBOM creator: missing · Timestamp: present",
                "  Biggest gaps: Component creator (0 of 4) · Filename (0 of 4) · Dependencies (0 of 4)",
                "  Note: 2 components have licences without acknowledgement; BSI TR-03183-2 counts only licences "
                        + "marked \"concluded\" (distribution licences) or \"declared\" (original licences).",
                "  Our reading of the EU Cyber Resilience Act; not legal advice.",
                ""));
        assertThat(text.indexOf("SBOM quality")).isLessThan(text.indexOf("Checked "));
    }

    @Test
    void showsAFailedEuLegalMinimumAndFormatProblems() {
        String text = writer.write(SampleReports.withQuality(SampleReports.failingQuality()));

        assertThat(text)
                .contains("  EU legal minimum: fail (Cannot confirm top-level dependencies: the SBOM does not name "
                        + "its product (CycloneDX metadata.component, SPDX described package).)\n")
                .contains("  SBOM creator: present · Timestamp: missing\n")
                .contains("  [INFO] Format version is below the BSI TR-03183-2 baseline (CycloneDX 1.6 or SPDX "
                        + "3.0.1); SBOMs delivered before 2026-02-20 may still meet TR 2.0.0\n")
                .contains("  [WARN] The SBOM contains vulnerability data; BSI TR-03183-2 says an SBOM must not\n")
                .contains("  Our reading of the EU Cyber Resilience Act; not legal advice.\n")
                .doesNotContain("Biggest gaps");
    }

    @Test
    void saysWhenCompletenessIsBelowTheMinimumThatFailedTheBuild() {
        String text = writer.write(SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:80"));

        assertThat(text).contains(String.join("\n",
                "",
                "SBOM quality",
                "  EU legal minimum: pass",
                "  Completeness: 21% against bsi-tr-03183-2@2.1.0 (9 of 42 required values filled)",
                "  [FAIL] Completeness 21% is below the minimum of 80%",
                "  SBOM creator: missing · Timestamp: present",
                ""));
        assertThat(text).contains("\n[FAIL] Build failed: --fail-on quality:80\n").doesNotContain("EU legal minimum not met");
    }

    @Test
    void saysWhenTheEuLegalMinimumFailedTheBuild() {
        String text = writer.write(SampleReports.failedOnQuality(SampleReports.failingQuality(), "quality:80"));

        // The EU legal minimum failing is the reason to name; one [FAIL] line, not two.
        assertThat(text).contains(String.join("\n",
                "",
                "SBOM quality",
                "  EU legal minimum: fail (Cannot confirm top-level dependencies: the SBOM does not name its product "
                        + "(CycloneDX metadata.component, SPDX described package).)",
                "  [FAIL] EU legal minimum not met",
                "  Completeness: 50% against bsi-tr-03183-2@2.1.0 (1 of 2 required values filled)",
                ""));
        assertThat(text).doesNotContain("is below the minimum");
    }

    @Test
    void namesNoMinimumWhenNoQualityRuleFailedTheBuild() {
        assertThat(writer.write(SampleReports.withQuality(SampleReports.minimalQuality())))
                .doesNotContain("[FAIL]").doesNotContain("below the minimum");
        assertThat(writer.write(SampleReports.withQuality(SampleReports.failingQuality())))
                .doesNotContain("[FAIL]").doesNotContain("not met");
    }

    @Test
    void qualityTextCannotInjectIntoTheTerminal() {
        String esc = String.valueOf((char) 0x1b);
        QualityResult hostile = new QualityResult(false, "no product" + esc + "[2K", "bsi-tr-03183-2@2.1.0", 0, 0, 1,
                List.of(), List.of(), false, false, List.of("a note\n::error::forged" + esc + "[31m"));

        String text = writer.write(SampleReports.withQuality(hostile));

        assertThat(text).doesNotContain(esc).doesNotContain("\n::error::");
        assertThat(text).contains("  EU legal minimum: fail (no product\\u001b[2K)\n")
                .contains("  Note: a note\\u000a::error::forged\\u001b[31m\n");
    }

    @Test
    void leavesTheQualitySectionOutWithoutAResult() {
        assertThat(writer.write(SampleReports.passing())).doesNotContain("SBOM quality");
    }

    @Test
    void listsAssessedFindingsAndThoseAwaitingApproval() {
        String text = writer.write(SampleReports.assessed());

        assertThat(text)
                .contains("[PASS] No actively exploited vulnerabilities, apart from 1 assessed as not affected\n")
                .contains("\nAssessed as not affected: 1\n"
                        + "  CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1: vulnerable_code_not_in_execute_path "
                        + "(approved by Jane Doe <jane@example.com> on 2026-11-01; expires 2027-05-01)\n")
                .contains("\nPending human review: 1\n"
                        + "  CVE-2020-8203  lodash 4.17.20: component_not_present "
                        + "(proposed by claude-code (agent); needs approvedBy from a person)\n")
                .doesNotContain("[PASS] No actively exploited vulnerabilities found");
        assertThat(text.indexOf("Assessed as not affected")).isLessThan(text.indexOf("Pending human review"));
    }

    @Test
    void marksAPendingExploitedFindingInTheHeadline() {
        assertThat(writer.write(SampleReports.pendingReview()))
                .contains("CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 -> no fixed version known yet "
                        + "(pending human review)")
                .contains("\nPending human review: 1\n"
                        + "  CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 (needs approvedBy from a person)\n");
    }

    @Test
    void saysWhenAnAssessmentExpired() {
        String text = writer.write(SampleReports.expiredAssessment());

        assertThat(text).contains("CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 -> upgrade to 2.15.0 "
                + "(on CISA's exploited list since 2021-12-10; assessment expired on 2026-11-13)");
        assertThat(text.indexOf("Pending human review")).isEqualTo(-1);
    }

    @Test
    void assessmentTextCannotInjectIntoTheTerminal() {
        String text = writer.write(SampleReports.hostileAssessment());

        assertThat(text).doesNotContain("\u001b").doesNotContain("\u202e").doesNotContain("\n::error::");
        assertThat(text).contains("Assessed as not affected: 1");
    }

    @Test
    void assessmentsComeAfterTheHeadline() {
        String text = writer.write(SampleReports.pendingReview());

        assertThat(text.indexOf("Build failed:")).isLessThan(text.indexOf("Pending human review"));
    }

    @Test
    void aPendingVulnerabilityIsNotCountedAsCutFromTheList() {
        String text = writer.write(SampleReports.withActiveAndPendingVulnerability());

        // The summary counts 2. The pending one is counted under "Pending human review" (Plan 3B ruling 10), so
        // the line counts the one it lists, and nothing was trimmed.
        assertThat(text)
                .contains("\nOther known vulnerabilities: 1 high\n"
                        + "  CVE-2099-0001  lodash 4.17.20 (high) -> upgrade to 4.17.21\n")
                .contains("\nPending human review: 1\n")
                .doesNotContain("most severe shown");
        assertThat(text.indexOf("CVE-2020-8203")).isEqualTo(text.lastIndexOf("CVE-2020-8203"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void anApprovalWithoutADateSaysNoDate() {
        Report base = SampleReports.assessed();
        Finding approved = base.findings().getFirst();
        Map<String, Object> assessment = new LinkedHashMap<>((Map<String, Object>) approved.details().get("assessment"));
        assessment.remove("approvedOn");
        Finding withoutDate = new Finding(approved.id(), approved.kind(), approved.severity(), approved.status(),
                approved.component(), Map.of("assessment", assessment), approved.fix(), approved.docsUrl());
        Report report = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                base.sbom(), base.result(), base.summary(), base.quality(), base.disclosure(),
                List.of(withoutDate, base.findings().get(1)), base.dataSources(), base.nextActions(),
                base.regulatoryNote(), base.agentNotes());

        assertThat(writer.write(report))
                .contains("(approved by Jane Doe <jane@example.com>; expires 2027-05-01)")
                .doesNotContain("on null");
    }

    @Test
    void anUnreadableSecurityMdIsANoteInTheDisclosureLine() {
        Report base = SampleReports.withDisclosureFound();
        Report report = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                base.sbom(), base.result(), base.summary(), base.quality(),
                new DisclosureResult("unreadable", "docs/SECURITY.md", "valid", ".well-known/security.txt",
                        "2027-05-20T00:00:00Z"),
                base.findings(), base.dataSources(), base.nextActions(), base.regulatoryNote(), base.agentNotes());

        assertThat(writer.write(report)).contains("Disclosure: SECURITY.md could not be read (docs/SECURITY.md) · ");
    }

    @Test
    void aSecurityMdUrlThatWasNotFetchedIsNotCheckedRatherThanUnreadable() {
        Report base = SampleReports.withDisclosureFound();
        String url = "https://raw.githubusercontent.com/witnyx/.github/HEAD/SECURITY.md";
        Report report = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                base.sbom(), base.result(), base.summary(), base.quality(),
                new DisclosureResult("unreadable", url, "valid", ".well-known/security.txt", "2027-05-20T00:00:00Z"),
                base.findings(), base.dataSources(), base.nextActions(), base.regulatoryNote(), base.agentNotes());

        // The data-source note says why: offline mode, or the error.
        assertThat(writer.write(report)).contains("Disclosure: SECURITY.md not checked (" + url + ") · ");
    }

    @Test
    void showsDisclosureGapsBeforeTheBuildResult() {
        String text = writer.write(SampleReports.withDisclosureGaps());

        assertThat(text).contains("\nDisclosure: SECURITY.md missing · security.txt expires on 2026-12-01 "
                + "(.well-known/security.txt)\n"
                + "  [WARN] SECURITY.md missing -> add one with a security contact (email address or URL)\n"
                + "  [INFO] security.txt (.well-known/security.txt) expires on 2026-12-01 -> renew Expires before then\n");
        assertThat(text.indexOf("Build failed:")).isLessThan(text.indexOf("Disclosure:"));
    }

    @Test
    void showsWhatWasFound() {
        assertThat(writer.write(SampleReports.withDisclosureFound()))
                .contains("\nDisclosure: SECURITY.md found (.github/SECURITY.md) · security.txt valid until 2027-05-20 "
                        + "(https://example.com/.well-known/security.txt)\n");
    }

    @Test
    void listsWhatIsWrongWithSecurityTxt() {
        assertThat(writer.write(SampleReports.withInvalidSecurityTxt()))
                .contains("Disclosure: SECURITY.md found (SECURITY.md) · security.txt invalid (.well-known/security.txt)\n")
                .contains("  [WARN] security.txt (.well-known/security.txt): no Contact field; no Expires field "
                        + "-> fix it (RFC 9116)\n");
    }

    @Test
    void disclosureTextCannotInjectIntoTheTerminal() {
        String text = writer.write(SampleReports.withHostileDisclosure());

        assertThat(text).doesNotContain("\u001b").doesNotContain("\u202e").doesNotContain("\n::error::");
        assertThat(text).contains("could not be fetched)").contains("[WARN] SECURITY.md (docs/SECURITY.md");
    }

    @Test
    void saysNothingAboutDisclosureWhenItWasNotChecked() {
        assertThat(writer.write(SampleReports.passing())).doesNotContain("Disclosure:");
    }

    @Test
    void saysWhyAFutureDatedApprovalIsPending() {
        String text = writer.write(SampleReports.futureApproval());

        assertThat(text).contains("\nPending human review: 1\n"
                + "  CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1: component_not_present "
                + "(needs approvedBy from a person; approvedOn 2030-01-01 is in the future)\n");
    }

    @Test
    void aRequiredSourceIsKnownByItsFlagNotItsName() {
        Report base = SampleReports.incomplete();
        Report report = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                base.sbom(), base.result(), base.summary(), base.findings(),
                List.of(DataSourceStatus.required("osv-mirror", "error", null, "HTTP 503"),
                        DataSourceStatus.required("cisa-kev", "ok", null, null),
                        DataSourceStatus.optional("osv", "error", null, "HTTP 500")),
                base.nextActions(), base.regulatoryNote(), base.agentNotes());

        assertThat(writer.write(report))
                .contains("[INCOMPLETE] 3 components not checked (osv-mirror: HTTP 503)\n")
                .contains("Note: osv: HTTP 500\n");
    }

    @Test
    void printsAnIncompleteRunWhoseCountsAreUnknown() {
        // No OSV answer, so the summary has no vulnerability counts (Plan 3A ruling 3).
        assertThat(SampleReports.incomplete().summary().vulnerabilities()).isNull();
        assertThat(writer.write(SampleReports.incomplete()))
                .contains("[INCOMPLETE]")
                .doesNotContain("Other known vulnerabilities");
    }

    @Test
    void aQualityFailureIsTheHeadlineNotAPass() {
        String text = writer.write(SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:80"));

        assertThat(text).contains("\n[FAIL] Build failed: --fail-on quality:80\n").doesNotContain("[PASS]");
    }

    @Test
    void warnsAboutExploitedVulnerabilitiesWhenAnotherRuleFailedTheBuild() {
        Report report = SampleReports.withResult(SampleReports.failing(),
                new Result(Result.FAIL, true, List.of("eol"), List.of("eol"), 1));

        assertThat(writer.write(report)).contains("\n\n[FAIL] Build failed: --fail-on eol\n"
                + "[WARN] 1 actively exploited vulnerability\n"
                + "  CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 -> upgrade to 2.15.0 "
                + "(on CISA's exploited list since 2021-12-10; used in ransomware)\n");
    }

    @Test
    void groupsEndOfLifeComponentsPerProductAndCycle() {
        // Groups appear in first-seen order, and the findings are in ReportFindings.ORDER: Spring Boot first.
        assertThat(writer.write(SampleReports.withGroupedEndOfLife())).contains("\n[WARN] 6 components past end of life\n"
                + "  Spring Boot 3.1 reached end of life on 2024-05-18 -> upgrade to 3.5.7 "
                + "(org.springframework.boot:spring-boot 3.1.12)\n"
                + "  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 "
                + "(org.springframework:spring-aop 6.0.23, org.springframework:spring-beans 6.0.23, "
                + "org.springframework:spring-context 6.0.23 and 2 more)\n");
    }

    @Test
    void saysWhenNoComparedComponentEndsBeforeTheSupportPeriod() {
        assertThat(writer.write(SampleReports.withSupportPeriodNoneFound()))
                .contains("\n\n[INFO] No compared component "
                        + "reaches end of life before the support period ends (2031-12)\n"
                        + "  Compared 2 of 3 components. The other 1 could not be compared.\n");
    }

    @Test
    void saysTheSupportPeriodWasNotComparedWithoutEndOfLifeData() {
        String text = writer.write(SampleReports.withSupportPeriodNotCompared());

        assertThat(text).contains("\n[INFO] Not compared with the support period (2031-12): no end-of-life data\n");
        assertThat(text).doesNotContain("Compared ");
    }

    @Test
    void saysNoOtherComponentWhenTheBlocksAboveHoldThemAndThatTheDeclaredEndHasPassed() {
        assertThat(writer.write(SampleReports.withEndedSupportPeriod())).contains("\n\n[INFO] No other component "
                + "reaches end of life before the support period ends (2025-06)\n"
                + "  Compared 1 of 3 components: 1 ends before the support period ends. The other 2 could not be "
                + "compared.\n"
                + "  The declared end of the support period, 2025-06, has passed.\n");
    }

    @Test
    void saysNothingAboutASupportPeriodWhenNoneIsDeclared() {
        for (Report report : SampleReports.all().values()) {
            if (report.supportPeriod() == null) {
                assertThat(writer.write(report)).doesNotContain("support period");
            }
        }
    }

    @Test
    void putsABlankLineBeforeTheEndOfLifeInfoHeader() {
        assertThat(writer.write(SampleReports.withEndOfLife()))
                .contains("(org.springframework:spring-core 6.0.23)\n\n[INFO] 1 component reaches end of life");
    }

    @Test
    void usesTheSingularForOneComponent() {
        Report base = SampleReports.passing();
        Report oneComponent = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), 1, 0), base.result(), base.summary(),
                base.quality(), base.disclosure(), base.findings(), base.dataSources(), base.nextActions(),
                base.regulatoryNote(), base.agentNotes());

        assertThat(writer.write(oneComponent)).contains("Checked 2026-11-14T09:12:03Z · 1 component\n");
        assertThat(writer.write(SampleReports.hostile())).contains("\n[INCOMPLETE] 1 component not checked (osv: ");
    }

    @Test
    void asciiStyleReplacesTheWritersOwnPunctuation() {
        String text = new TextReportWriter(new TextStyle(true, false))
                .write(SampleReports.withQuality(SampleReports.minimalQuality()));

        assertThat(text).doesNotContain("—").doesNotContain("→").doesNotContain("·")
                .contains("Witnyx release security check - my-app 2.4.1\n")
                .contains("  SBOM creator: missing | Timestamp: present\n")
                .contains("Free tools and documentation -> witnyx.dev\n")
                .doesNotContain("Continuous monitoring");
    }

    @Test
    void colourWrapsOnlyTheStatusTags() {
        TextReportWriter coloured = new TextReportWriter(new TextStyle(false, true));

        assertThat(coloured.write(SampleReports.failing()))
                .isEqualTo(writer.write(SampleReports.failing()).replace("[FAIL]", "\033[31m[FAIL]\033[0m"));
        assertThat(coloured.write(SampleReports.passing()))
                .isEqualTo(writer.write(SampleReports.passing()).replace("[PASS]", "\033[32m[PASS]\033[0m"));
        assertThat(coloured.write(SampleReports.incomplete())).isEqualTo(writer.write(SampleReports.incomplete())
                .replace("[INCOMPLETE]", "\033[33m[INCOMPLETE]\033[0m"));
        assertThat(coloured.write(SampleReports.withEndOfLife())).isEqualTo(writer.write(SampleReports.withEndOfLife())
                .replace("[FAIL]", "\033[31m[FAIL]\033[0m").replace("[INFO]", "\033[36m[INFO]\033[0m"));
    }

    @Test
    void outsideTextIsNeverColoured() {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding forged = new Finding("[PASS] forged", f.kind(), f.severity(), f.status(), f.component(), f.details(),
                f.fix(), f.docsUrl());

        String text = new TextReportWriter(new TextStyle(false, true))
                .write(SampleReports.withFindings(base, List.of(forged)));

        assertThat(text).contains("\n  [PASS] forged  org.apache.logging.log4j:log4j-core 2.14.1 -> upgrade to 2.15.0")
                .doesNotContain("\033[32m");
    }

    @Test
    void namesTheManifestFilesInTheUpgradeHint() {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding withFiles = new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                new Fix("upgrade", "2.15.0", List.of("pom.xml", "core/pom.xml")), f.docsUrl());

        assertThat(writer.write(SampleReports.withFindings(base, List.of(withFiles))))
                .contains("-> upgrade to 2.15.0 in pom.xml, core/pom.xml (on CISA's exploited list since 2021-12-10");
    }

    @Test
    void aGroupedEndOfLifeLineNamesTheManifestFilesOfEveryComponent() {
        Report base = SampleReports.withGroupedEndOfLife();
        List<Finding> findings = new ArrayList<>();
        for (Finding f : base.findings()) {
            // Each Spring Framework artifact lives in its own module; the root pom.xml declares them all.
            String module = f.component().name().substring(f.component().name().indexOf(':') + 1);
            findings.add(new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                    new Fix("upgrade", f.fix().to(), List.of(module + "/pom.xml", "pom.xml")), f.docsUrl()));
        }

        // The union of the group's files, at most five, not only the first component's (ruling 8).
        assertThat(writer.write(SampleReports.withFindings(base, findings))).contains(
                "  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 in "
                        + "spring-aop/pom.xml, pom.xml, spring-beans/pom.xml, spring-context/pom.xml, "
                        + "spring-core/pom.xml (org.springframework:spring-aop 6.0.23, ");
    }

    @Test
    void labelsAKnownMaliciousPackage() {
        String text = writer.write(SampleReports.malicious());

        assertThat(text).contains("[FAIL] 1 known malicious package — build failed");
        assertThat(text).contains("MAL-2025-20690  flatmap-stream 0.1.1 (critical, known malicious package) -> remove it");
    }

    // Spec §6, matching rules: components without a purl are counted as "not checked" and named in the report.
    @Test
    void namesTheComponentsThatWereNotChecked() {
        assertThat(writer.write(SampleReports.failing()))
                .contains("3 components (1 not checked: no package ID or version)\nNot checked: nested-lib 1.0.0\n");
    }

    @Test
    void namesTenComponentsThatWereNotCheckedAndCountsTheRest() {
        List<ComponentRef> components = IntStream.rangeClosed(1, 12)
                .mapToObj(i -> new ComponentRef(null, "lib-" + i, null))
                .toList();

        assertThat(writer.write(SampleReports.passingWithout(components)))
                .contains("14 components (12 not checked: no package ID or version)\n"
                        + "Not checked: lib-1, lib-2, lib-3, lib-4, lib-5, lib-6, lib-7, lib-8, lib-9, lib-10 and 2 more\n");
    }

    @Test
    void namesNoComponentWhenARequiredSourceFailed() {
        // Then every component is not checked, so a list of the ones without a package URL would mislead.
        assertThat(writer.write(SampleReports.incomplete())).doesNotContain("Not checked:");
    }

    @Test
    void aComponentNameCannotStartANewLine() {
        String text = writer.write(SampleReports.passingWithout(
                List.of(new ComponentRef(null, "evil\n::error::forged\u001b[2K", "1.0\r"))));

        assertThat(text).contains("Not checked: evil").doesNotContain("\n::error::", "\u001b", "\r");
    }
}
