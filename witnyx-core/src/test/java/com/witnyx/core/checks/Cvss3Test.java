package com.witnyx.core.checks;

import com.witnyx.core.report.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class Cvss3Test {

    // Published NVD scores for common vectors.
    @ParameterizedTest
    @CsvSource({
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H, 10.0",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 9.8",
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H, 9.1",
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H, 7.8",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 7.5",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N, 6.1",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N, 5.9",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N, 4.3",
            "CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N, 1.6",
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N, 0.0"})
    void computesTheBaseScore(String vector, double expected) {
        assertThat(Cvss3.baseScore(vector)).isEqualTo(expected);
    }

    @Test
    void ignoresExtraTemporalMetrics() {
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O")).isEqualTo(9.8);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "garbage"})
    void rejectsVectorsItCannotScore(String vector) {
        assertThat(Cvss3.baseScore(vector)).isNull();
    }

    @Test
    void ratesScoresAsInTheSpecification() {
        assertThat(Cvss3.rating(9.0)).isEqualTo(Severity.CRITICAL);
        assertThat(Cvss3.rating(8.9)).isEqualTo(Severity.HIGH);
        assertThat(Cvss3.rating(7.0)).isEqualTo(Severity.HIGH);
        assertThat(Cvss3.rating(6.9)).isEqualTo(Severity.MEDIUM);
        assertThat(Cvss3.rating(4.0)).isEqualTo(Severity.MEDIUM);
        assertThat(Cvss3.rating(3.9)).isEqualTo(Severity.LOW);
        assertThat(Cvss3.rating(0.0)).isEqualTo(Severity.LOW);
    }
}
