package com.witnyx.cli.mcp;

import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** One fixed explanation per kind of finding (Plan 5 ruling 8). */
class FindingExplanationsTest {

    /** The law's three-letter abbreviation as a whole word, spelled in two parts so this file has no bare copy. */
    private static final String BARE_ABBREVIATION = "\\b" + "C" + "RA" + "\\b";

    @Test
    void everyKindHasTwoToFourSentencesOfPlainAscii() {
        for (FindingKind kind : FindingKind.values()) {
            String text = FindingExplanations.of(kind);

            assertThat(text.split("(?<=\\.)\\s+")).as(kind.id()).hasSizeBetween(2, 4);
            assertThat(text.chars()).as(kind.id()).allMatch(c -> c >= 0x20 && c < 0x7F);
            assertThat(text).as(kind.id()).endsWith(".");
        }
    }

    @Test
    void noExplanationSpeaksForTheLaw() {
        for (FindingKind kind : FindingKind.values()) {
            assertThat(FindingExplanations.of(kind)).as(kind.id())
                    .doesNotContainIgnoringCase("complian")
                    .doesNotContainPattern(BARE_ABBREVIATION)
                    .doesNotContainIgnoringCase("Cyber Resilience")
                    .doesNotContainIgnoringCase("legal advice")
                    .doesNotContainIgnoringCase("approvedBy");
        }
    }

    @Test
    void eachExplanationNamesWhatItsKindChecks() {
        assertThat(FindingExplanations.of(FindingKind.EXPLOITED)).contains("Known Exploited Vulnerabilities");
        assertThat(FindingExplanations.of(FindingKind.EOL)).contains("endoflife.date");
        assertThat(FindingExplanations.of(FindingKind.QUALITY)).contains("EU legal minimum").contains("BSI TR-03183-2");
        assertThat(FindingExplanations.of(FindingKind.DISCLOSURE)).contains("SECURITY.md").contains("RFC 9116");
        assertThat(FindingExplanations.of(FindingKind.VULNERABILITY)).contains("OSV")
                .contains("does not replace a full vulnerability scanner");
    }

    @Test
    void aKnownMaliciousPackageHasItsOwnExplanation() {
        Finding malicious = new Finding("MAL-2025-20690", FindingKind.VULNERABILITY, Severity.CRITICAL,
                FindingStatus.ACTIVE, null, Map.of("malicious", true), Fix.investigate(),
                "https://docs.witnyx.dev/findings/vulnerability");
        Finding ordinary = new Finding("CVE-2099-0001", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.ACTIVE, null, Map.of(), Fix.investigate(), "https://docs.witnyx.dev/findings/vulnerability");

        String text = FindingExplanations.of(malicious);

        assertThat(text).isEqualTo(FindingExplanations.MALICIOUS).contains("OpenSSF").contains("Remove it");
        assertThat(text.split("(?<=\\.)\\s+")).hasSizeBetween(2, 4);
        assertThat(text.chars()).allMatch(c -> c >= 0x20 && c < 0x7F);
        assertThat(text).doesNotContainIgnoringCase("complian").doesNotContainPattern(BARE_ABBREVIATION)
                .doesNotContainIgnoringCase("Cyber Resilience").doesNotContainIgnoringCase("legal advice");
        assertThat(FindingExplanations.of(ordinary)).isEqualTo(FindingExplanations.of(FindingKind.VULNERABILITY));
    }

    @Test
    void anEndOfLifeFindingBeforeTheSupportPeriodEndHasItsOwnExplanation() {
        Finding marked = new Finding("eol:spring-framework@7.0", FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE,
                null, Map.of("eolFrom", "2027-07-31", "beforeSupportPeriodEnd", "2031-12"), Fix.investigate(),
                "https://docs.witnyx.dev/findings/eol");
        // A cycle already past its end keeps the end-of-life text, marker or not: it is the more urgent one.
        Finding past = new Finding("eol:spring-framework@6.0", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                null, Map.of("eolFrom", "2024-06-30", "beforeSupportPeriodEnd", "2031-12"), Fix.investigate(),
                "https://docs.witnyx.dev/findings/eol");

        String text = FindingExplanations.of(marked);

        assertThat(text).isEqualTo(FindingExplanations.BEFORE_SUPPORT_PERIOD_END).contains("support period")
                .contains("do not set or change it");
        assertThat(text.split("(?<=\\.)\\s+")).hasSizeBetween(2, 4);
        assertThat(text.chars()).allMatch(c -> c >= 0x20 && c < 0x7F);
        assertThat(text).doesNotContainIgnoringCase("complian").doesNotContainPattern(BARE_ABBREVIATION)
                .doesNotContainIgnoringCase("Cyber Resilience").doesNotContainIgnoringCase("legal advice");
        assertThat(FindingExplanations.of(past)).isEqualTo(FindingExplanations.of(FindingKind.EOL));
    }
}
