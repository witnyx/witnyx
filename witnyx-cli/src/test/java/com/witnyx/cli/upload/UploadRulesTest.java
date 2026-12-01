package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The contract's values: its instants and the gaps it accepts (upload contract, version 1; Plan U ruling 3). */
class UploadRulesTest {

    /** The contract's pattern for {@code reportedAt} and {@code failedAt}. */
    private static final Pattern CONTRACT_INSTANT =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z");
    private static final Instant AT = Instant.parse("2026-11-18T10:00:00Z");
    private static final String ENV_32 = "abcdefghijklmnopqrstuvwxyz-01234";
    private static final String COMMIT_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static Gap gap(String environment, String event, String commit) {
        return new Gap(AT, environment, event, commit, GapReason.NETWORK);
    }

    @ParameterizedTest
    @CsvSource({
            "2026-11-18T10:00:00Z,           2026-11-18T10:00:00.000Z",
            "2026-11-18T10:00:00.5Z,         2026-11-18T10:00:00.500Z",
            "2026-11-18T10:00:00.123456789Z, 2026-11-18T10:00:00.123Z",
            "2026-11-18T10:00:00.999999999Z, 2026-11-18T10:00:00.999Z",
            "0000-01-01T00:00:00Z,           0000-01-01T00:00:00.000Z",
            "9999-12-31T23:59:59.999Z,       9999-12-31T23:59:59.999Z"})
    void instantWritesExactlyThreeFractionDigitsAndCutsTheRest(String at, String written) {
        assertThat(UploadRules.instant(Instant.parse(at))).isEqualTo(written).matches(CONTRACT_INSTANT);
    }

    @Test
    void instantIsWrittenInUtcWhateverOffsetItCameFrom() {
        Instant at = OffsetDateTime.parse("2026-11-18T12:30:00.25+02:30").toInstant();

        assertThat(UploadRules.instant(at)).isEqualTo("2026-11-18T10:00:00.250Z");
    }

    @ParameterizedTest
    @ValueSource(strings = {"-0001-12-31T23:59:59.999Z", "+10000-01-01T00:00:00Z"})
    void instantRefusesAYearOutside0000To9999(String at) {
        assertThatThrownBy(() -> UploadRules.instant(Instant.parse(at)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("outside the years 0000 to 9999: " + at);
    }

    @Test
    void instantRefusesTheFirstAndTheLastInstant() {
        assertThatThrownBy(() -> UploadRules.instant(Instant.MIN)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UploadRules.instant(Instant.MAX)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void validGapAcceptsAFullGap() {
        Gap full = new Gap(Instant.parse("9999-12-31T23:59:59.999Z"), ENV_32, "release", COMMIT_64,
                GapReason.RATE_LIMITED);

        assertThat(UploadRules.validGap(full)).isTrue();
    }

    @Test
    void validGapAcceptsAMinimalGap() {
        Gap minimal = new Gap(Instant.parse("0000-01-01T00:00:00Z"), "a", "deploy", null, GapReason.OTHER);

        assertThat(UploadRules.validGap(minimal)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "0", "prod", "prod-", "eu-west-1", "9-9", ENV_32})
    void validGapAcceptsAnEnvironmentOfOneTo32LowercaseLettersDigitsAndDashes(String environment) {
        assertThat(UploadRules.validGap(gap(environment, "deploy", null))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", ENV_32 + "5", "Production", "PROD", "-prod", "prod_eu", "prod eu", "prod.eu",
            " prod", "prod\n"})
    void validGapRefusesAnEnvironmentTheContractRefuses(String environment) {
        assertThat(UploadRules.validGap(gap(environment, "deploy", null))).isFalse();
    }

    @Test
    void validGapRefusesAnEnvironmentWithALetterOutsideAscii() {
        assertThat(UploadRules.validGap(gap("caf" + (char) 0xE9, "deploy", null))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"deploy", "release"})
    void validGapAcceptsBothEvents(String event) {
        assertThat(UploadRules.validGap(gap("prod", event, null))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "Deploy", "RELEASE", "publish", "deploy ", "deploys"})
    void validGapRefusesAnyOtherEvent(String event) {
        assertThat(UploadRules.validGap(gap("prod", event, null))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"abcdef0", "0123456789abcdef0123456789abcdef01234567", COMMIT_64})
    void validGapAcceptsACommitOf7To64LowercaseHexCharacters(String commit) {
        assertThat(UploadRules.validGap(gap("prod", "deploy", commit))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abcdef", COMMIT_64 + "0", "ABCDEF0", "abcdeF0", "abcdefg", "abcdef0 ", " abcdef0"})
    void validGapRefusesACommitTheContractRefuses(String commit) {
        assertThat(UploadRules.validGap(gap("prod", "deploy", commit))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"-0001-12-31T23:59:59.999Z", "+10000-01-01T00:00:00Z"})
    void validGapRefusesAFailureTimeOutsideTheYears0000To9999(String at) {
        Gap gap = new Gap(Instant.parse(at), "prod", "deploy", null, GapReason.TIMEOUT);

        assertThat(UploadRules.validGap(gap)).isFalse();
    }

    @Test
    void aGapNeedsEveryMemberButTheCommit() {
        assertThatThrownBy(() -> new Gap(null, "prod", "deploy", null, GapReason.NETWORK))
                .isInstanceOf(NullPointerException.class).hasMessage("failedAt");
        assertThatThrownBy(() -> new Gap(AT, null, "deploy", null, GapReason.NETWORK))
                .isInstanceOf(NullPointerException.class).hasMessage("environment");
        assertThatThrownBy(() -> new Gap(AT, "prod", null, null, GapReason.NETWORK))
                .isInstanceOf(NullPointerException.class).hasMessage("event");
        assertThatThrownBy(() -> new Gap(AT, "prod", "deploy", null, null))
                .isInstanceOf(NullPointerException.class).hasMessage("reason");
    }

    @Test
    void theCapsAreTheContracts() {
        assertThat(UploadRules.UPLOAD_VERSION).isEqualTo(1);
        assertThat(UploadRules.MAX_GAPS).isEqualTo(100);
        assertThat(UploadRules.METADATA_CAP).isEqualTo(65_536);
        assertThat(UploadRules.SBOM_CAP).isEqualTo(52_428_800);
        assertThat(UploadRules.REPORT_CAP).isEqualTo(8_388_608);
        assertThat(UploadRules.CLIENT_NAME).matches(UploadRules.ENVIRONMENT);
        assertThat(UploadRules.REPORT_SCHEMA).isEqualTo("https://witnyx.dev/schemas/report/v1.json");
    }
}
