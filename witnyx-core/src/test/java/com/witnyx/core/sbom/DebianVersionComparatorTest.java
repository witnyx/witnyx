package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DebianVersionComparatorTest {

    private static final Comparator<String> DPKG = DebianVersionComparator.INSTANCE;

    /** The table dpkg tests itself against (scripts/t/Dpkg_Version.t, its __DATA__ section): a, b, sign of a vs b. */
    @ParameterizedTest
    @CsvSource(delimiter = ' ', value = {
            "1.0-1 2.0-2 -1",
            "2.2~rc-4 2.2-1 -1",
            "2.2-1 2.2~rc-4 1",
            "1.0000-1 1.0-1 0",
            "1 0:1 0",
            "0 0:0-0 0",
            "2:2.5 1:7.5 1",
            "1:0foo 0foo 1",
            "0:0foo 0foo 0",
            "0foo 0foo 0",
            "0foo-0 0foo 0",
            "0foo 0foo-0 0",
            "0foo 0fo 1",
            "0foo-0 0foo+ -1",
            "0foo~1 0foo -1",
            "0foo~foo+Bar 0foo~foo+bar -1",
            "0foo~~ 0foo~ -1",
            "1~ 1 -1",
            "12345+that-really-is-some-ver-0 12345+that-really-is-some-ver-10 -1",
            "0foo-0 0foo-01 -1",
            "0foo.bar 0foobar 1",
            "0foo.bar 0foo1bar 1",
            "0foo.bar 0foo0bar 1",
            "0foo1bar-1 0foobar-1 -1",
            "0foo2.0 0foo2 1",
            "0foo2.0.0 0foo2.10.0 -1",
            "0foo2.0 0foo2.0.0 -1",
            "0foo2.0 0foo2.10 -1",
            "0foo2.1 0foo2.10 -1",
            "1.09 1.9 0",
            "1.0.8+nmu1 1.0.8 1",
            "3.11 3.10+nmu1 1",
            "0.9j-20080306-4 0.9i-20070324-2 1",
            "1.2.0~b7-1 1.2.0~b6-1 1",
            "1.011-1 1.06-2 1",
            "0.0.9+dfsg1-1 0.0.8+dfsg1-3 1",
            "4.6.99+svn6582-1 4.6.99+svn6496-1 1",
            "53 52 1",
            "0.9.9~pre122-1 0.9.9~pre111-1 1",
            "2:2.3.2-2+lenny2 2:2.3.2-2 1",
            "1:3.8.1-1 3.8.GA-1 1",
            "1.0.1+gpl-1 1.0.1-2 1",
            "1a 1000a -1"})
    void followsDpkgsOwnTable(String a, String b, int expected) {
        assertThat(Integer.signum(DPKG.compare(a, b))).isEqualTo(expected);
        assertThat(Integer.signum(DPKG.compare(b, a))).isEqualTo(-expected);
    }

    /** deb-version(7): "the following parts are in sorted order: '~~', '~~a', '~', the empty part, 'a'". */
    @Test
    void sortsATildeBeforeEverythingEvenTheEnd() {
        assertStrictlyIncreasing("1.0~~", "1.0~~a", "1.0~", "1.0", "1.0a");
        assertStrictlyIncreasing("1.0~rc1", "1.0");
        assertStrictlyIncreasing("2.0~1", "2.0");
        assertStrictlyIncreasing("3.0.11-1~deb12u2", "3.0.11-1~deb12u3", "3.0.11-1");
    }

    @ParameterizedTest
    @CsvSource({
            "1.2.3-1, 1.2.3-1+deb12u1",
            "1.2.3-1+deb12u1, 1.2.3-1+deb12u2",
            "1.2.3-1+deb12u2, 1.2.3-2",
            "1.0-1, 1.0-1ubuntu0.1",
            "1.0-1ubuntu0.1, 1.0-1ubuntu0.22.04.1",
            "2.9.13+dfsg-1ubuntu0.3, 2.9.13+dfsg-1ubuntu0.4",
            "1.0, 1.0+dfsg"})
    void ordersSecurityUpdatesAboveTheVersionTheyPatch(String lower, String higher) {
        assertStrictlyIncreasing(lower, higher);
    }

    @Test
    void comparesTheEpochFirst() {
        assertStrictlyIncreasing("9.9", "1:2.0", "2:0.1");
        assertStrictlyIncreasing("1:9.9-9", "01:10.0");
        assertThat(DPKG.compare("1:1.0", "001:1.0")).isZero();
        assertStrictlyIncreasing("1:1", "99999999999999999999:1", "100000000000000000000:1");
    }

    /** Letters sort before every other character but after the end of the part and the tilde. */
    @Test
    void sortsLettersBeforeNonLetters() {
        assertStrictlyIncreasing("1.0~", "1.0", "1.0A", "1.0Z", "1.0a", "1.0z", "1.0+", "1.0.");
        assertStrictlyIncreasing("1.0a", "1.0+");
    }

    @Test
    void splitsTheRevisionAtTheLastHyphen() {
        assertStrictlyIncreasing("1.2-3-4", "1.2-3-5", "1.2-4-1");
        assertThat(DPKG.compare("1.0", "1.0-0")).isZero();
        assertThat(DPKG.compare("1.0-", "1.0")).isZero();
    }

    @Test
    void comparesLongNumbersWithoutOverflow() {
        assertStrictlyIncreasing("1.99999999999999999999", "1.100000000000000000000");
        assertThat(DPKG.compare("1.000000000000000000001", "1.1")).isZero();
    }

    /** Versions dpkg refuses still get a place in the order: nothing throws, and the order stays total. */
    @Test
    void isATotalOrderOnAnyText() {
        List<String> versions = new ArrayList<>(List.of("", " ", ":", "-", "~", "0", "1", "1.0", "1.0-0", "1.0-1",
                "1.0-", "1:", ":1.0", "a:1.0", "1:1.0", "0:1.0", "1:1.0-1", "1.0~rc1", "1.0~", "1.0~~", "1.0a",
                "1.0+", "1.0+dfsg-1", "1.0-1+deb12u1", "1.0-1ubuntu0.1", "1.0-1~bpo12+1", "-1", "1--1", "1:2:3",
                "2.0", "10", "010", "1.0 1", "1.0" + Character.toString(0xE9), "1.0" + Character.toString(0x1F600)));
        for (String a : versions) {
            for (String b : versions) {
                assertThat(Integer.signum(DPKG.compare(a, b)))
                        .as("antisymmetry for '%s' and '%s'", a, b)
                        .isEqualTo(-Integer.signum(DPKG.compare(b, a)));
            }
        }
        for (String a : versions) {
            for (String b : versions) {
                for (String c : versions) {
                    boolean chain = DPKG.compare(a, b) <= 0 && DPKG.compare(b, c) <= 0;
                    assertThat(!chain || DPKG.compare(a, c) <= 0)
                            .as("transitivity for '%s' <= '%s' <= '%s'", a, b, c)
                            .isTrue();
                }
            }
        }
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> DPKG.compare(null, "1.0")).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> DPKG.compare("1.0", null)).isInstanceOf(NullPointerException.class);
    }

    private static void assertStrictlyIncreasing(String... versions) {
        for (int i = 0; i + 1 < versions.length; i++) {
            assertThat(DPKG.compare(versions[i], versions[i + 1]))
                    .as("%s < %s", versions[i], versions[i + 1])
                    .isNegative();
            assertThat(DPKG.compare(versions[i + 1], versions[i]))
                    .as("%s > %s", versions[i + 1], versions[i])
                    .isPositive();
        }
    }
}
