package com.witnyx.core.report;

import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import static com.witnyx.core.testing.TestText.u;
import static org.assertj.core.api.Assertions.assertThat;

/** Golden files for the text report (spec §16; Plan 3A ruling 20). */
class TextReportGoldenTest {

    private final TextReportWriter writer = new TextReportWriter();

    @Test
    void failing() {
        Golden.assertMatches(writer.write(SampleReports.failing()), "golden/text/failing.txt");
    }

    @Test
    void passing() {
        Golden.assertMatches(writer.write(SampleReports.passing()), "golden/text/passing.txt");
    }

    @Test
    void incomplete() {
        Golden.assertMatches(writer.write(SampleReports.incomplete()), "golden/text/incomplete.txt");
    }

    @Test
    void assessed() {
        Golden.assertMatches(writer.write(SampleReports.assessed()), "golden/text/assessed.txt");
    }

    @Test
    void endOfLife() {
        Golden.assertMatches(writer.write(SampleReports.withEndOfLife()), "golden/text/end-of-life.txt");
    }

    @Test
    void supportPeriod() {
        Golden.assertMatches(writer.write(SampleReports.withSupportPeriod()), "golden/text/support-period.txt");
    }

    @Test
    void failedOnQuality() {
        Golden.assertMatches(writer.write(SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:50")),
                "golden/text/failed-on-quality.txt");
    }

    @Test
    void hostile() {
        Golden.assertMatches(writer.write(SampleReports.hostile()), "golden/text/hostile.txt");
    }

    @Test
    void groupedEndOfLife() {
        Golden.assertMatches(writer.write(SampleReports.withGroupedEndOfLife()), "golden/text/grouped-end-of-life.txt");
    }

    @Test
    void failingInAscii() {
        Golden.assertMatches(new TextReportWriter(new TextStyle(true, false)).write(SampleReports.failing()),
                "golden/text/failing-ascii.txt");
    }

    /** The checklist for hostile.txt, which is generated rather than typed: every outside string is escaped. */
    @Test
    void hostileOutputEscapesEveryOutsideString() {
        assertThat(writer.write(SampleReports.hostile()).lines().toList()).contains(
                "Witnyx release security check — app" + u(0x1b) + "]0;title" + u(0x07) + " 1" + u(0x0a)
                        + "::error::x",
                "[FAIL] 1 actively exploited vulnerability — build failed",
                "  " + u(0xa0) + "::add-mask::CVE-2021-44228  evil" + u(0x0a)
                        + "[PASS] No actively exploited vulnerabilities found" + u(0x0a) + "::error::forged 1.0"
                        + u(0x0d) + u(0x9b) + "2K -> upgrade to 2.0 " + u(0x23)
                        + "#vso[task.setvariable variable=x]1 (on CISA's exploited list since 2021-12-10" + u(0x1b)
                        + "[2K)",
                "[INCOMPLETE] 1 component not checked (osv: HTTP 500" + u(0x0a) + "::warning::forged " + u(0x202e)
                        + "boom)",
                "Checked 2026-11-14T09:12:03Z · 3 components");
    }
}
