package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The {@code metadata} part: its exact JSON, and what the contract would refuse (Plan U ruling 3). */
class UploadMetadataTest {

    private static final Instant REPORTED = Instant.parse("2026-11-18T10:00:00.123456Z");
    private static final Instant LAST = Instant.parse("9999-12-31T23:59:59.999Z");
    private static final String ENV_32 = "abcdefghijklmnopqrstuvwxyz-01234";
    private static final String COMMIT_40 = "0123456789abcdef0123456789abcdef01234567";
    private static final String COMMIT_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String VERSION_32 = "1.0.0-0123456789abcdef0123456789";
    private static final Gap WITH_COMMIT = new Gap(Instant.parse("2026-11-17T09:00:00Z"), "production", "deploy",
            "abcdef1", GapReason.NETWORK);
    private static final Gap WITHOUT_COMMIT = new Gap(Instant.parse("2026-11-17T09:30:00.5Z"), "staging", "release",
            null, GapReason.RATE_LIMITED);

    private static String json(UploadMetadata metadata) {
        return new String(metadata.toJson(), UTF_8);
    }

    private static UploadMetadata withGaps(List<Gap> gaps) {
        return new UploadMetadata("production", "deploy", null, REPORTED, "0.4.0", gaps);
    }

    @Test
    void writesAFullMetadataAsCompactJsonWithItsMembersInRuling3sOrder() {
        UploadMetadata metadata = new UploadMetadata("production", "deploy", COMMIT_40, REPORTED, "0.4.0",
                List.of(WITH_COMMIT, WITHOUT_COMMIT));
        String expected = "{\"uploadVersion\":1,\"environment\":\"production\",\"event\":\"deploy\","
                + "\"commit\":\"" + COMMIT_40 + "\",\"reportedAt\":\"2026-11-18T10:00:00.123Z\","
                + "\"client\":{\"name\":\"witnyx\",\"version\":\"0.4.0\"},"
                + "\"gaps\":["
                + "{\"failedAt\":\"2026-11-17T09:00:00.000Z\",\"environment\":\"production\",\"event\":\"deploy\","
                + "\"commit\":\"abcdef1\",\"reason\":\"network\"},"
                + "{\"failedAt\":\"2026-11-17T09:30:00.500Z\",\"environment\":\"staging\",\"event\":\"release\","
                + "\"reason\":\"rate_limited\"}"
                + "]}";

        assertThat(json(metadata)).isEqualTo(expected);
        assertThat(metadata.toJson()).isEqualTo(expected.getBytes(UTF_8));
    }

    @Test
    void writesAMinimalMetadataWithoutCommitClientOrGaps() {
        UploadMetadata metadata = new UploadMetadata("prod", "release", null, Instant.parse("2026-11-18T10:00:00Z"),
                null, List.of());

        assertThat(json(metadata)).isEqualTo("{\"uploadVersion\":1,\"environment\":\"prod\",\"event\":\"release\","
                + "\"reportedAt\":\"2026-11-18T10:00:00.000Z\"}");
    }

    @Test
    void nullGapsMeanNoGaps() {
        UploadMetadata metadata = new UploadMetadata("prod", "deploy", null, Instant.parse("2026-11-18T10:00:00Z"),
                null, null);

        assertThat(metadata.gaps()).isEmpty();
        assertThat(json(metadata)).isEqualTo("{\"uploadVersion\":1,\"environment\":\"prod\",\"event\":\"deploy\","
                + "\"reportedAt\":\"2026-11-18T10:00:00.000Z\"}");
    }

    @ParameterizedTest
    @ValueSource(strings = {"1", "0.4.0", "1.0.0-SNAPSHOT", "1.0.0+build.7", "2026.11.18-rc.1", VERSION_32})
    void sendsTheClientForAVersionTheContractAccepts(String version) {
        UploadMetadata metadata = new UploadMetadata("prod", "deploy", null, REPORTED, version, List.of());

        assertThat(json(metadata)).contains(",\"client\":{\"name\":\"witnyx\",\"version\":\"" + version + "\"}}");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", VERSION_32 + "0", "1.0.0 beta", "1.0.0_rc1", "1.0/2", "unknown version", " 1.0.0"})
    void leavesOutTheClientForAVersionTheContractRefuses(String version) {
        UploadMetadata metadata = new UploadMetadata("prod", "deploy", null, REPORTED, version, List.of());

        assertThat(json(metadata)).doesNotContain("client").doesNotContain("witnyx");
    }

    @Test
    void leavesOutTheClientForAVersionWithACharacterOutsideAscii() {
        UploadMetadata metadata = new UploadMetadata("prod", "deploy", null, REPORTED, "1.0." + (char) 0xE9,
                List.of());

        assertThat(json(metadata)).doesNotContain("client");
    }

    @Test
    void keepsItsOwnUnmodifiableCopyOfTheGaps() {
        List<Gap> gaps = new ArrayList<>(List.of(WITH_COMMIT));
        UploadMetadata metadata = withGaps(gaps);

        gaps.add(WITHOUT_COMMIT);

        assertThat(metadata.gaps()).containsExactly(WITH_COMMIT);
        assertThatThrownBy(() -> metadata.gaps().add(WITHOUT_COMMIT))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", ENV_32 + "5", "Production", "-prod", "prod_eu"})
    void refusesAnEnvironmentTheContractRefuses(String environment) {
        assertThatThrownBy(() -> new UploadMetadata(environment, "deploy", null, REPORTED, null, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("environment is not one the upload contract accepts");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "Deploy", "publish"})
    void refusesAnEventOtherThanDeployOrRelease(String event) {
        assertThatThrownBy(() -> new UploadMetadata("prod", event, null, REPORTED, null, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("event is not deploy or release");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abcdef", COMMIT_64 + "0", "ABCDEF1", "abcdefg"})
    void refusesACommitTheContractRefuses(String commit) {
        assertThatThrownBy(() -> new UploadMetadata("prod", "deploy", commit, REPORTED, null, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("commit is not 7 to 64 lowercase hex characters");
    }

    @Test
    void refusesAReportedAtOutsideTheYears0000To9999() {
        assertThatThrownBy(() -> new UploadMetadata("prod", "deploy", null, Instant.parse("+10000-01-01T00:00:00Z"),
                null, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("outside the years 0000 to 9999: +10000-01-01T00:00:00Z");
    }

    @Test
    void refusesAGapTheContractRefusesAndNamesItsIndex() {
        Gap bad = new Gap(Instant.parse("2026-11-17T09:00:00Z"), "Bad Env", "deploy", null, GapReason.OTHER);

        assertThatThrownBy(() -> withGaps(List.of(WITH_COMMIT, WITHOUT_COMMIT, bad)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("gaps[2] is not one the upload contract accepts");
    }

    @Test
    void acceptsAtMost100Gaps() {
        assertThat(withGaps(Collections.nCopies(100, WITH_COMMIT)).gaps()).hasSize(100);
        assertThatThrownBy(() -> withGaps(Collections.nCopies(101, WITH_COMMIT)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("more than 100 gaps: 101");
    }

    @Test
    void needsAnEnvironmentAnEventAndAReportedAt() {
        assertThatThrownBy(() -> new UploadMetadata(null, "deploy", null, REPORTED, null, List.of()))
                .isInstanceOf(NullPointerException.class).hasMessage("environment");
        assertThatThrownBy(() -> new UploadMetadata("prod", null, null, REPORTED, null, List.of()))
                .isInstanceOf(NullPointerException.class).hasMessage("event");
        assertThatThrownBy(() -> new UploadMetadata("prod", "deploy", null, null, null, List.of()))
                .isInstanceOf(NullPointerException.class).hasMessage("reportedAt");
    }

    @Test
    void staysWellUnderTheMetadataCapWith100MaximalGaps() {
        Gap maximal = new Gap(LAST, ENV_32, "release", COMMIT_64, GapReason.RATE_LIMITED);
        UploadMetadata metadata = new UploadMetadata(ENV_32, "release", COMMIT_64, LAST, VERSION_32,
                Collections.nCopies(UploadRules.MAX_GAPS, maximal));

        byte[] json = metadata.toJson();

        // Each gap is 206 bytes; the whole is about a third of the 65,536-byte cap.
        assertThat(json).hasSize(20_983);
        assertThat(json.length).isLessThanOrEqualTo(UploadRules.METADATA_CAP);
    }
}
