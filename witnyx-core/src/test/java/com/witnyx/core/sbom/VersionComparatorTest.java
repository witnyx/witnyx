package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Comparator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class VersionComparatorTest {

    @ParameterizedTest
    @CsvSource({
            "2.14.1, 2.15.0",
            "2.15.0-rc1, 2.15.0",
            "1.9, 1.10",
            "4.17.20, 4.17.21",
            "v1.2.3, v1.2.4",
            "2.0-beta9, 2.0",
            "1.0.0, 1.0.0.1",
            "1.0.Final, 1.0.1",
            "1.0.RC1, 1.0.Final",
            "1.0-alpha1, 1.0-beta1",
            "1.0-beta2, 1.0-rc1",
            "1.0-SNAPSHOT, 1.0",
            "1.0, 1.0-sp1",
            "2.0.0-next.3, 2.0.0",
            "1.0-dev, 1.0-next",
            "1, 1-sp1",
            "1.0, 1-sp1",
            "1.0-sp1, 1.0.1",
            "1.0-alpha.0, 1.0-alpha.sp",
            "v1.2.3, 1.2.4",
            "1.0, 1.0.post1",
            "1.0.post1, 1.0.1",
            "1.0.dev1, 1.0a1"})
    void ordersVersions(String lower, String higher) {
        assertThat(VersionComparator.INSTANCE.compare(lower, higher)).isNegative();
        assertThat(VersionComparator.INSTANCE.compare(higher, lower)).isPositive();
    }

    @ParameterizedTest
    @CsvSource({
            "1.0, 1.0",
            "01.2, 1.2",
            "1.0.Final, 1.0.final",
            "1.0, 1.0.0",
            "1.0.0, 1.0.Final",
            "1.0, 1.0-GA",
            "2.5.RELEASE, 2.5",
            "v1.2.3, 1.2.3",
            "1.0.GA, 1.0.Final",
            "1.0-alpha1, 1.0-a1",
            "2.0.RC1, 2.0.CR1",
            "1.0-rc1, 1.0.0-rc1"})
    void treatsEquivalentVersionsAsEqual(String a, String b) {
        assertThat(VersionComparator.INSTANCE.compare(a, b)).isZero();
        assertThat(VersionComparator.INSTANCE.compare(b, a)).isZero();
    }

    @Test
    void isATotalOrder() {
        List<String> versions = List.of("1", "1.0", "1.0.0", "1-sp1", "1.0-sp1", "1.0.1", "1.0-rc1", "1.0.0-rc1",
                "1.0-alpha1", "1.0-a1", "1.0.Final", "1.0.GA", "1.0-SNAPSHOT", "1.0-dev", "1.0-next", "2.0",
                "v2.0.1", "2.0.0-beta9", "10.0", "9.4.53.v20231009", "1.0-alpha.Final", "1.0-alpha.sp",
                "1.0-alpha.0", "1.0-alpha.1", "1.0-alpha", "1.0.post1", "1.0.dev1");
        Comparator<String> order = VersionComparator.INSTANCE;
        for (String a : versions) {
            for (String b : versions) {
                assertThat(Integer.signum(order.compare(a, b)))
                        .as("antisymmetry for %s and %s", a, b)
                        .isEqualTo(-Integer.signum(order.compare(b, a)));
            }
        }
        for (String a : versions) {
            for (String b : versions) {
                for (String c : versions) {
                    boolean chain = order.compare(a, b) <= 0 && order.compare(b, c) <= 0;
                    assertThat(!chain || order.compare(a, c) <= 0)
                            .as("transitivity for %s <= %s <= %s", a, b, c)
                            .isTrue();
                }
            }
        }
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> VersionComparator.INSTANCE.compare(null, "1.0"))
                .isInstanceOf(NullPointerException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Debian", "Debian:12", "Debian:13", "Ubuntu", "Ubuntu:22.04:LTS", "Ubuntu:Pro:18.04:LTS",
            "debian:12", "UBUNTU", " Debian :12"})
    void ordersDebianAndUbuntuEcosystemsByDpkgRules(String ecosystem) {
        assertThat(VersionComparator.forOsvEcosystem(ecosystem)).isSameAs(DebianVersionComparator.INSTANCE);
    }

    /** OSV's apk-based ecosystems (the ones osv.dev orders with apk-tools' rules). */
    @ParameterizedTest
    @ValueSource(strings = {"Alpine", "Alpine:v3.20", "Alpine:v3.23", "alpine:v3.20", "Wolfi", "Chainguard", "MinimOS",
            "Alpaquita", "Alpaquita:stream", "BellSoft Hardened Containers", "CleanStart", " Wolfi "})
    void ordersApkEcosystemsByApkToolsRules(String ecosystem) {
        assertThat(VersionComparator.forOsvEcosystem(ecosystem)).isSameAs(AlpineVersionComparator.INSTANCE);
    }

    /** OSV's RPM-based ecosystems (osv.dev's RPM ones, and Photon OS, whose packages are RPMs too). */
    @ParameterizedTest
    @ValueSource(strings = {"Red Hat", "Red Hat:enterprise_linux:9::appstream", "Rocky Linux", "Rocky Linux:9",
            "AlmaLinux", "AlmaLinux:8", "SUSE", "SUSE:Linux Enterprise Server 15 SP5", "openSUSE",
            "openSUSE:Leap 15.5", "Mageia", "Mageia:9", "openEuler", "openEuler:22.03-LTS", "Azure Linux",
            "Azure Linux:3", "Photon OS", "Photon OS:5.0", "RED HAT", " Rocky Linux :9"})
    void ordersRpmEcosystemsByRpmRules(String ecosystem) {
        assertThat(VersionComparator.forOsvEcosystem(ecosystem)).isSameAs(RpmVersionComparator.INSTANCE);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Maven", "npm", "PyPI", "Go", "Debianish", "Ubuntu-like", "Alpine Linux", "RedHat",
            "Rocky", "SUSE Linux", "Echo", "GIT"})
    void keepsTheGeneralOrderForEveryOtherEcosystem(String ecosystem) {
        assertThat(VersionComparator.forOsvEcosystem(ecosystem)).isSameAs(VersionComparator.INSTANCE);
    }

    @Test
    void choosesTheOrderByPackageUrlType() {
        assertThat(VersionComparator.forPurlType("deb")).isSameAs(DebianVersionComparator.INSTANCE);
        assertThat(VersionComparator.forPurlType("DEB")).isSameAs(DebianVersionComparator.INSTANCE);
        assertThat(VersionComparator.forPurlType("apk")).isSameAs(AlpineVersionComparator.INSTANCE);
        assertThat(VersionComparator.forPurlType("APK")).isSameAs(AlpineVersionComparator.INSTANCE);
        assertThat(VersionComparator.forPurlType("rpm")).isSameAs(RpmVersionComparator.INSTANCE);
        assertThat(VersionComparator.forPurlType("Rpm")).isSameAs(RpmVersionComparator.INSTANCE);
        for (String type : new String[] {"maven", "npm", "pypi", "golang", "alpm", "generic", "", null}) {
            assertThat(VersionComparator.forPurlType(type)).as("purl type %s", type).isSameAs(VersionComparator.INSTANCE);
        }
    }
}
