package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RpmVersionComparatorTest {

    private static final Comparator<String> RPM = RpmVersionComparator.INSTANCE;

    /**
     * The table rpm tests rpmvercmp against (tests/rpmvercmp.at), with the oddities it documents as current
     * behaviour (RhBug:811992): a, b, sign of a vs b.
     */
    @ParameterizedTest
    @CsvSource(delimiter = ' ', value = {
            "1.0 1.0 0",
            "1.0 2.0 -1",
            "2.0 1.0 1",
            "2.0.1 2.0.1 0",
            "2.0 2.0.1 -1",
            "2.0.1 2.0 1",
            "2.0.1a 2.0.1a 0",
            "2.0.1a 2.0.1 1",
            "2.0.1 2.0.1a -1",
            "5.5p1 5.5p1 0",
            "5.5p1 5.5p2 -1",
            "5.5p2 5.5p1 1",
            "5.5p10 5.5p10 0",
            "5.5p1 5.5p10 -1",
            "5.5p10 5.5p1 1",
            "10xyz 10.1xyz -1",
            "10.1xyz 10xyz 1",
            "xyz10 xyz10 0",
            "xyz10 xyz10.1 -1",
            "xyz10.1 xyz10 1",
            "xyz.4 xyz.4 0",
            "xyz.4 8 -1",
            "8 xyz.4 1",
            "xyz.4 2 -1",
            "2 xyz.4 1",
            "5.5p2 5.6p1 -1",
            "5.6p1 5.5p2 1",
            "5.6p1 6.5p1 -1",
            "6.5p1 5.6p1 1",
            "6.0.rc1 6.0 1",
            "6.0 6.0.rc1 -1",
            "10b2 10a1 1",
            "10a2 10b2 -1",
            "1.0aa 1.0aa 0",
            "1.0a 1.0aa -1",
            "1.0aa 1.0a 1",
            "10.0001 10.0001 0",
            "10.0001 10.1 0",
            "10.1 10.0001 0",
            "10.0001 10.0039 -1",
            "10.0039 10.0001 1",
            "4.999.9 5.0 -1",
            "5.0 4.999.9 1",
            "20101121 20101121 0",
            "20101121 20101122 -1",
            "20101122 20101121 1",
            "2_0 2_0 0",
            "2.0 2_0 0",
            "2_0 2.0 0",
            "a a 0",
            "a+ a+ 0",
            "a+ a_ 0",
            "a_ a+ 0",
            "+a +a 0",
            "+a _a 0",
            "_a +a 0",
            "+_ +_ 0",
            "_+ +_ 0",
            "_+ _+ 0",
            "+ _ 0",
            "_ + 0",
            "1.0~rc1 1.0~rc1 0",
            "1.0~rc1 1.0 -1",
            "1.0 1.0~rc1 1",
            "1.0~rc1 1.0~rc2 -1",
            "1.0~rc2 1.0~rc1 1",
            "1.0~rc1~git123 1.0~rc1~git123 0",
            "1.0~rc1~git123 1.0~rc1 -1",
            "1.0~rc1 1.0~rc1~git123 1",
            "1.0^ 1.0^ 0",
            "1.0^ 1.0 1",
            "1.0 1.0^ -1",
            "1.0^git1 1.0^git1 0",
            "1.0^git1 1.0 1",
            "1.0 1.0^git1 -1",
            "1.0^git1 1.0^git2 -1",
            "1.0^git2 1.0^git1 1",
            "1.0^git1 1.01 -1",
            "1.01 1.0^git1 1",
            "1.0^20160101 1.0^20160101 0",
            "1.0^20160101 1.0.1 -1",
            "1.0.1 1.0^20160101 1",
            "1.0^20160101^git1 1.0^20160101^git1 0",
            "1.0^20160102 1.0^20160101^git1 1",
            "1.0^20160101^git1 1.0^20160102 -1",
            "1.0~rc1^git1 1.0~rc1^git1 0",
            "1.0~rc1^git1 1.0~rc1 1",
            "1.0~rc1 1.0~rc1^git1 -1",
            "1.0^git1~pre 1.0^git1~pre 0",
            "1.0^git1 1.0^git1~pre 1",
            "1.0^git1~pre 1.0^git1 -1",
            "1b.fc17 1b.fc17 0",
            "1b.fc17 1.fc17 -1",
            "1.fc17 1b.fc17 1",
            "1g.fc17 1g.fc17 0",
            "1g.fc17 1.fc17 1",
            "1.fc17 1g.fc17 -1"})
    void followsRpmsOwnTable(String a, String b, int expected) {
        assertThat(Integer.signum(RPM.compare(a, b))).isEqualTo(expected);
        assertThat(Integer.signum(RPM.compare(b, a))).isEqualTo(-expected);
    }

    /** rpm reads every character other than an ASCII letter, a digit, "~" and "^" as a separator. */
    @Test
    void readsNonAsciiCharactersAsSeparators() {
        String alpha = Character.toString(0x3B1);
        String beta = Character.toString(0x3B2);
        assertThat(RPM.compare("1.1." + alpha, "1.1." + beta)).isZero();
        assertThat(RPM.compare("1.1." + alpha + alpha, "1.1." + beta)).isZero();
        assertThat(RPM.compare("1.1" + Character.toString(0x1F600) + "1", "1.1.1")).isZero();
    }

    /** The general order ranked each of these pairs the other way. */
    @Test
    void ordersWhatTheGeneralOrderGotWrong() {
        assertStrictlyIncreasing("1.0~1", "1.0");
        assertStrictlyIncreasing("2.0", "1:1.0");
        assertStrictlyIncreasing("1.0", "1.0^git1");
        assertStrictlyIncreasing("1.0", "1.0a");
    }

    @Test
    void comparesTheEpochFirst() {
        assertStrictlyIncreasing("9.9-9", "1:1.0-1", "1:9.9-9", "2:0.1-1");
        assertThat(RPM.compare("0:1.0-1", "1.0-1")).isZero();
        assertThat(RPM.compare(":1.0-1", "1.0-1")).isZero();
        assertThat(RPM.compare("01:1.0-1", "1:1.0-1")).isZero();
        assertStrictlyIncreasing("1:1", "99999999999999999999:1", "100000000000000000000:1");
    }

    /** The release follows the last hyphen; a version with a release ranks above the same version without one. */
    @Test
    void comparesTheReleaseAfterTheVersion() {
        assertStrictlyIncreasing("1.0", "1.0-0", "1.0-1", "1.0-2", "1.0.1-1");
        assertStrictlyIncreasing("3.0.7-24.el9", "3.0.7-25.el9", "3.0.7-25.el9_3", "3.0.7-25.el9_3.1", "3.0.7-26.el9");
        assertStrictlyIncreasing("1.0-2-3", "1.0-3-1");
        assertStrictlyIncreasing("1.0~rc1-9", "1.0-1", "1.0^git1-1");
    }

    @ParameterizedTest
    @CsvSource({
            "1.1.1k-12.el8_9, 1.1.1k-14.el8_10",
            "1.1.1l-150400.7.28.1, 1.1.1l-150400.7.31.1",
            "1.1.1l-150400.7.31.1, 1.1.1w-150600.5.3.1",
            "2.4.57-5.el9, 2.4.57-5.el9_1.1",
            "1:3.0.7-24.el9, 1:3.0.7-25.el9_3"})
    void ordersDistributionUpdatesAboveTheVersionTheyPatch(String lower, String higher) {
        assertStrictlyIncreasing(lower, higher);
    }

    @Test
    void comparesLongNumbersWithoutOverflow() {
        assertStrictlyIncreasing("1.99999999999999999999", "1.100000000000000000000");
        assertThat(RPM.compare("1.000000000000000000001", "1.1")).isZero();
    }

    /** Every text gets a place in the order: nothing throws, and the order stays total. */
    @Test
    void isATotalOrderOnAnyText() {
        List<String> versions = new ArrayList<>(List.of("", " ", ":", "-", "~", "^", ".", "0", "1", "a", "A",
                "1.0", "1.0.", "1.0-", "1.0-0", "1.0-1", "1.0-.", "1.0-~", "1.0-^", "1:", ":1.0", "a:1.0", "1:1.0",
                "0:1.0", "1:1.0-1", "1.0~rc1", "1.0~", "1.0~~", "1.0^", "1.0^~", "1.0a", "1.0A", "1.0+", "1_0",
                "-1", "1--1", "1:2:3", "1-2:3", "2.0", "10", "010", "1.0 1", "xyz.4",
                "1.0" + Character.toString(0xE9), "1.0" + Character.toString(0x1F600)));
        for (String a : versions) {
            for (String b : versions) {
                assertThat(Integer.signum(RPM.compare(a, b)))
                        .as("antisymmetry for '%s' and '%s'", a, b)
                        .isEqualTo(-Integer.signum(RPM.compare(b, a)));
            }
        }
        for (String a : versions) {
            for (String b : versions) {
                for (String c : versions) {
                    boolean chain = RPM.compare(a, b) <= 0 && RPM.compare(b, c) <= 0;
                    assertThat(!chain || RPM.compare(a, c) <= 0)
                            .as("transitivity for '%s' <= '%s' <= '%s'", a, b, c)
                            .isTrue();
                }
            }
        }
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> RPM.compare(null, "1.0")).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> RPM.compare("1.0", null)).isInstanceOf(NullPointerException.class);
    }

    private static void assertStrictlyIncreasing(String... versions) {
        for (int i = 0; i + 1 < versions.length; i++) {
            assertThat(RPM.compare(versions[i], versions[i + 1]))
                    .as("%s < %s", versions[i], versions[i + 1])
                    .isNegative();
            assertThat(RPM.compare(versions[i + 1], versions[i]))
                    .as("%s > %s", versions[i + 1], versions[i])
                    .isPositive();
        }
    }
}
