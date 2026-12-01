package com.witnyx.core.report;

import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.Test;

/** The full JSON report, pinned (spec §16) and checked against the published schema (Plan 3A ruling 14). */
class JsonReportGoldenTest {

    private final JsonReportWriter writer = new JsonReportWriter();

    @Test
    void failingReport() {
        check(SampleReports.failing(), "golden/json/failing.json");
    }

    @Test
    void incompleteReport() {
        check(SampleReports.incomplete(), "golden/json/incomplete.json");
    }

    @Test
    void assessedReport() {
        check(SampleReports.assessed(), "golden/json/assessed.json");
    }

    private void check(Report report, String golden) {
        // Jackson's pretty printer and the trailing newline use the platform line separator.
        String json = writer.write(report).replace("\r\n", "\n");
        SchemaAssert.assertValid(Schemas.resource("report"), json);
        Golden.assertMatches(json, golden);
    }
}
