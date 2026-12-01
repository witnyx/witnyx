package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AlpineVersionComparatorTest {

    private static final Comparator<String> APK = AlpineVersionComparator.INSTANCE;

    /** Rows of the table apk-tools 3 tests itself against (test/unit/version.data): a, b, sign of a vs b. */
    @ParameterizedTest
    @CsvSource(delimiter = ' ', value = {
            "2.34 0.1.0_alpha 1",
            "23_foo 4_beta 1",
            "1.0 1.0bc -1",
            "0.1.0_alpha 0.1.0_alpha 0",
            "0.1.0_alpha2 0.1.0_alpha 1",
            "1.0.4-r3 1.0.4-r4 -1",
            "1.1 1.1_alpha1 1",
            "1.2.1 1.2 1",
            "0.8_beta4 4.8-r1 -1",
            "3.10.18-r1 2.3.0b-r1 1",
            "2.3.0b-r1 2.3.0b-r2 -1",
            "0.12.3 0.12 1",
            "3.1_p16 3.1_p17 -1",
            "1.06-r6 006 -1",
            "2.01.01_alpha10 0.94 1",
            "1.39 1.00_beta2 1",
            "2.5.1-r8 2.5.1a-r1 -1",
            "20040401 2.0.0_rc3-r1 1",
            "3.0.0-r2 021109-r3 -1",
            "3.9_pre20060124 0.01 1",
            "0.01 0.06 -1",
            "1.1.7 6b-r7 -1",
            "0.10.0 0.10.1_rc1 -1",
            "0.15.1b-r2 0.15.1b 1",
            "2.1_pre20 2.1_pre26 -1",
            "2.10.1 02.08.01b 1",
            "1.2.07.8 1.2.12.04 -1",
            "1.07.5 1.07 1",
            "0.59s-r11 0.65 -1",
            "1.2.9.1-r1 1.2.9.1 1",
            "1.3_pre1-r1 1.3.2 -1",
            "1.0_p10-r0 1.0_p9-r0 1",
            "0.1.0_alpha_pre2 0.1.0_alpha -1",
            "1.0.0_pre20191002222144-r0 1.0.0_pre20210530193627-r0 -1",
            "6.0_pre1 6.0 -1",
            "6.0_p1 6.0 1",
            "8.2.0 8.2.001 -1",
            "8.2.0015 8.2.002 -1",
            "1.0~1234 1.0~2345 -1",
            "1.0~1234-r1 1.0~2345-r0 -1",
            "1.0~1234-r1 1.0~1234-r0 1"})
    void followsApkToolsOwnTable(String a, String b, int expected) {
        assertThat(Integer.signum(APK.compare(a, b))).isEqualTo(expected);
        assertThat(Integer.signum(APK.compare(b, a))).isEqualTo(-expected);
    }

    /** A "_p" suffix is a patch above the release, an "_rc" suffix a pre-release below it. */
    @Test
    void ordersPatchesAboveAndReleaseCandidatesBelowTheRelease() {
        assertStrictlyIncreasing("1.2.3_rc1-r0", "1.2.3-r0", "1.2.3-r1", "1.2.3_p1-r0", "1.2.3_p2-r0", "1.2.4-r0");
    }

    @Test
    void ranksTheSuffixes() {
        assertStrictlyIncreasing("1.0_alpha", "1.0_beta", "1.0_pre", "1.0_rc", "1.0", "1.0_cvs", "1.0_svn",
                "1.0_git", "1.0_hg", "1.0_p");
        assertStrictlyIncreasing("1.0_rc", "1.0_rc1", "1.0_rc2", "1.0_rc10", "1.0");
        assertStrictlyIncreasing("1.0_alpha_pre1", "1.0_alpha", "1.0_alpha_p1");
    }

    @Test
    void ordersLettersAndRevisions() {
        assertStrictlyIncreasing("1.0", "1.0a", "1.0b", "1.0z", "1.0.0", "1.0.1");
        assertStrictlyIncreasing("1.0", "1.0-r0", "1.0-r1", "1.0-r2", "1.0-r10");
        assertThat(APK.compare("1.0-r01", "1.0-r1")).isZero();
    }

    /** After the first number, a number with a leading zero compares as text, as apk-tools 3 does. */
    @Test
    void comparesNumbersWithALeadingZeroAsText() {
        assertStrictlyIncreasing("1.001", "1.01", "1.010", "1.1", "1.2", "1.10");
        assertThat(APK.compare("01.0", "1.0")).isZero();
        assertThat(APK.compare("1.0_rc01", "1.0_rc1")).isZero();
    }

    /** A commit hash after "~" compares as text: it is not a number. */
    @Test
    void comparesCommitHashesAsText() {
        assertStrictlyIncreasing("1.0~10", "1.0~9", "1.0~a");
        assertStrictlyIncreasing("1.0~abc-r0", "1.0~abc-r1");
    }

    @Test
    void comparesLongNumbersWithoutOverflow() {
        assertStrictlyIncreasing("1.18446744073709551615", "1.18446744073709551616", "1.100000000000000000000");
        assertStrictlyIncreasing("18446744073709551615", "18446744073709551616");
        assertStrictlyIncreasing("1.0-r18446744073709551615", "1.0-r18446744073709551616");
    }

    /**
     * A version apk-tools refuses is cut at the first token it cannot read: it ranks below the valid version it
     * starts with, above a pre-release of that version, and level with any version cut at the same place.
     */
    @Test
    void ranksAVersionApkToolsRefusesBelowItsValidStart() {
        assertStrictlyIncreasing("1.0_alpha", "1.0_foo", "1.0", "1.0-r0");
        assertStrictlyIncreasing("1.0_alpha", "1.0A", "1.0");
        assertThat(APK.compare("1.0_foo", "1.0-x")).isZero();
        assertThat(APK.compare("", "abc")).isZero();
        assertStrictlyIncreasing("abc", "0");
    }

    /** Versions apk-tools refuses still get a place in the order: nothing throws, and the order stays total. */
    @Test
    void isATotalOrderOnAnyText() {
        List<String> versions = new ArrayList<>(List.of("", " ", "a", "_", "-", "~", ".", ".1", "-r1", "0", "1",
                "01", "1.0", "1.0.0", "1.01", "1.001", "1.1", "1.010", "1.0a", "1.0bc", "1.0A", "1.0_alpha",
                "1.0_alpha1", "1.0_alpha_pre1", "1.0_rc1", "1.0_p1", "1.0_git20240101", "1.0_foo", "1.0_", "1.0__p",
                "1.0-r0", "1.0-r1", "1.0-r", "1.0-r1-r2", "1.0-x", "1.0~", "1.0~abc", "1.0~ABC", "1.0~abc-r1",
                "1.0_rc1-r0", "1.0b-r1", "18446744073709551616", "1.0" + Character.toString(0xE9),
                "1.0" + Character.toString(0x1F600)));
        for (String a : versions) {
            for (String b : versions) {
                assertThat(Integer.signum(APK.compare(a, b)))
                        .as("antisymmetry for '%s' and '%s'", a, b)
                        .isEqualTo(-Integer.signum(APK.compare(b, a)));
            }
        }
        for (String a : versions) {
            for (String b : versions) {
                for (String c : versions) {
                    boolean chain = APK.compare(a, b) <= 0 && APK.compare(b, c) <= 0;
                    assertThat(!chain || APK.compare(a, c) <= 0)
                            .as("transitivity for '%s' <= '%s' <= '%s'", a, b, c)
                            .isTrue();
                }
            }
        }
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> APK.compare(null, "1.0")).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> APK.compare("1.0", null)).isInstanceOf(NullPointerException.class);
    }

    private static void assertStrictlyIncreasing(String... versions) {
        for (int i = 0; i + 1 < versions.length; i++) {
            assertThat(APK.compare(versions[i], versions[i + 1]))
                    .as("%s < %s", versions[i], versions[i + 1])
                    .isNegative();
            assertThat(APK.compare(versions[i + 1], versions[i]))
                    .as("%s > %s", versions[i + 1], versions[i])
                    .isPositive();
        }
    }
}
