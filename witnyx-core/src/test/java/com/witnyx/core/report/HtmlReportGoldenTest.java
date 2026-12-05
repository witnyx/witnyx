package com.witnyx.core.report;

import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

/** Golden files for the HTML report (spec §10.4, §16). */
class HtmlReportGoldenTest {

    private final HtmlReportWriter writer = new HtmlReportWriter();

    @Test
    void failing() {
        Golden.assertMatches(writer.write(SampleReports.failing()), "golden/html/failing.html");
    }

    @Test
    void passing() {
        Golden.assertMatches(writer.write(SampleReports.passing()), "golden/html/passing.html");
    }

    @Test
    void incomplete() {
        Golden.assertMatches(writer.write(SampleReports.incomplete()), "golden/html/incomplete.html");
    }

    @Test
    void assessed() {
        Golden.assertMatches(writer.write(SampleReports.assessed()), "golden/html/assessed.html");
    }

    @Test
    void endOfLife() {
        Golden.assertMatches(writer.write(SampleReports.withGroupedEndOfLife()), "golden/html/end-of-life.html");
    }

    @Test
    void supportPeriod() {
        Golden.assertMatches(writer.write(SampleReports.withSupportPeriod()), "golden/html/support-period.html");
    }

    @Test
    void failedOnQuality() {
        Golden.assertMatches(
                writer.write(SampleReports.failedOnQuality(SampleReports.failingQuality(), "quality:80")),
                "golden/html/failed-on-quality.html");
    }

    @Test
    void malicious() {
        Golden.assertMatches(writer.write(SampleReports.malicious()), "golden/html/malicious.html");
    }

    @Test
    void vulnerabilities() {
        Golden.assertMatches(writer.write(SampleReports.withVulnerabilities()), "golden/html/vulnerabilities.html");
    }

    @Test
    void disclosureGaps() {
        Golden.assertMatches(writer.write(SampleReports.withDisclosureGaps()), "golden/html/disclosure-gaps.html");
    }

    @Test
    void hostile() {
        Golden.assertMatches(writer.write(SampleReports.hostile()), "golden/html/hostile.html");
    }
}
