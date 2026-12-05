package com.witnyx.core.report;

import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import static com.witnyx.core.testing.TestText.u;
import static org.assertj.core.api.Assertions.assertThat;

/** Golden files for the Markdown report (spec §16; Plan 3A ruling 20). */
class MarkdownReportGoldenTest {

    private final MarkdownReportWriter writer = new MarkdownReportWriter();

    @Test
    void failing() {
        Golden.assertMatches(writer.write(SampleReports.failing()), "golden/markdown/failing.md");
    }

    @Test
    void passing() {
        Golden.assertMatches(writer.write(SampleReports.passing()), "golden/markdown/passing.md");
    }

    @Test
    void incomplete() {
        Golden.assertMatches(writer.write(SampleReports.incomplete()), "golden/markdown/incomplete.md");
    }

    @Test
    void assessed() {
        Golden.assertMatches(writer.write(SampleReports.assessed()), "golden/markdown/assessed.md");
    }

    @Test
    void endOfLife() {
        Golden.assertMatches(writer.write(SampleReports.withEndOfLife()), "golden/markdown/end-of-life.md");
    }

    @Test
    void supportPeriod() {
        Golden.assertMatches(writer.write(SampleReports.withSupportPeriod()), "golden/markdown/support-period.md");
    }

    @Test
    void failedOnQuality() {
        Golden.assertMatches(writer.write(SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:50")),
                "golden/markdown/failed-on-quality.md");
    }

    @Test
    void hostile() {
        Golden.assertMatches(writer.write(SampleReports.hostile()), "golden/markdown/hostile.md");
    }

    @Test
    void groupedEndOfLife() {
        Golden.assertMatches(writer.write(SampleReports.withGroupedEndOfLife()),
                "golden/markdown/grouped-end-of-life.md");
    }

    /** The checklist for hostile.md, which is generated rather than typed: every outside string is a code span. */
    @Test
    void hostileOutputEscapesEveryOutsideString() {
        assertThat(writer.write(SampleReports.hostile()).lines().toList()).contains(
                "## Witnyx release security check — `app" + u(0x1b) + "]0;title" + u(0x07) + " 1" + u(0x0a)
                        + "::error::x`",
                "❌ **1 actively exploited vulnerability** — build failed",
                "⚠️ **Incomplete:** 1 component not checked (`osv: HTTP 500" + u(0x0a) + "::warning::forged "
                        + u(0x202e) + "boom`)",
                // OSV failed, so the counts it would give are absent and the row says so (Task 3, ruling 12).
                "| Actively exploited | not checked |",
                "- `" + u(0xa0) + "::add-mask::CVE-2021-44228` in `evil" + u(0x0a)
                        + "[PASS] No actively exploited vulnerabilities found" + u(0x0a) + "::error::forged 1.0"
                        + u(0x0d) + u(0x9b) + "2K` → upgrade to `2.0 " + u(0x23)
                        + "#vso[task.setvariable variable=x]1` (on CISA's exploited list since `2021-12-10"
                        + u(0x1b) + "[2K`)");
    }
}
