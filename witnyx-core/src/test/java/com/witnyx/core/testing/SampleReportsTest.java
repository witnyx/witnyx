package com.witnyx.core.testing;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SampleReportsTest {

    @Test
    void allFindsEverySampleReport() {
        // all() finds the samples by reflection, so a change there could quietly drop them: the writer and schema
        // tests would then run over fewer reports. 27 samples existed when this test was written; later tasks may
        // add more, never fewer.
        assertThat(SampleReports.all()).hasSizeGreaterThanOrEqualTo(27)
                .containsKeys("failing", "passing", "incomplete", "hostile", "assessed", "withGroupedEndOfLife",
                        "withQuality(minimalQuality)", "withQuality(failingQuality)",
                        "failedOnQuality(failingQuality, quality:80)");
    }
}
