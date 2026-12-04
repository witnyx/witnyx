package com.witnyx.core.feeds.osv;

import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class DistroReleaseTest {

    private static final Purl DEB = Purl.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2");
    private static final Purl UBUNTU = Purl.parse("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10");
    private static final Purl APK = Purl.parse("pkg:apk/alpine/openssl@3.3.0-r0");
    private static final Purl RPM = Purl.parse("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7");

    private static Optional<DistroRelease> of(Purl purl, String distro) {
        return DistroRelease.of(purl, distro);
    }

    @Test
    void readsDebianReleasesByNumberOrCodename() {
        for (String distro : new String[] {"debian-12", "debian-12.7", "bookworm", "12", "debian-bookworm",
                "Debian-12"}) {
            assertThat(of(DEB, distro)).as(distro).contains(new DistroRelease("Debian", "12"));
        }
        assertThat(of(DEB, "trixie")).contains(new DistroRelease("Debian", "13"));
    }

    @Test
    void readsUbuntuReleasesByNumberOrCodename() {
        assertThat(of(UBUNTU, "ubuntu-22.04")).contains(new DistroRelease("Ubuntu", "22.04"));
        assertThat(of(UBUNTU, "jammy")).contains(new DistroRelease("Ubuntu", "22.04"));
        assertThat(of(UBUNTU, "22.04")).contains(new DistroRelease("Ubuntu", "22.04"));
        assertThat(of(UBUNTU, "ubuntu-24.10")).contains(new DistroRelease("Ubuntu", "24.10"));
    }

    @Test
    void readsAlpineRedHatRockyAndAlmaLinuxReleases() {
        assertThat(of(APK, "alpine-3.20.3")).contains(new DistroRelease("Alpine", "v3.20"));
        assertThat(of(APK, "3.20.3")).contains(new DistroRelease("Alpine", "v3.20"));
        assertThat(of(APK, "v3.20")).contains(new DistroRelease("Alpine", "v3.20"));
        assertThat(of(RPM, "rhel-8.7")).contains(new DistroRelease("Red Hat", "8"));
        assertThat(of(Purl.parse("pkg:rpm/rocky/openssl@3.0.7-25.el9"), "rocky-9.3"))
                .contains(new DistroRelease("Rocky Linux", "9"));
        assertThat(of(Purl.parse("pkg:rpm/almalinux/openssl@3.0.7-25.el9"), "almalinux-9.3"))
                .contains(new DistroRelease("AlmaLinux", "9"));
    }

    @Test
    void readsNothingItDoesNotKnow() {
        assertThat(of(DEB, null)).isEmpty();
        assertThat(of(DEB, "debian-sid")).isEmpty();
        assertThat(of(DEB, "unstable")).isEmpty();
        assertThat(of(RPM, "sles-15.5")).isEmpty();
        assertThat(of(Purl.parse("pkg:rpm/opensuse/curl@8.0-1.1"), "opensuse-leap-15.5")).isEmpty();
        assertThat(of(Purl.parse("pkg:npm/lodash@4.17.21"), "12")).isEmpty();
        assertThat(of(APK, "edge")).isEmpty();
    }

    @Test
    void ranksTheReleasesOwnEcosystemAboveItsVariants() {
        DistroRelease jammy = new DistroRelease("Ubuntu", "22.04");
        DistroRelease rhel8 = new DistroRelease("Red Hat", "8");
        DistroRelease bookworm = new DistroRelease("Debian", "12");

        assertThat(jammy.rank("Ubuntu:22.04:LTS")).isEqualTo(2);
        assertThat(jammy.rank("ubuntu:22.04:lts")).isEqualTo(2);
        assertThat(jammy.rank("Ubuntu:Pro:22.04:LTS")).isEqualTo(1);
        assertThat(jammy.rank("Ubuntu:Pro:FIPS-updates:22.04:LTS")).isEqualTo(1);
        assertThat(jammy.rank("Ubuntu:20.04:LTS")).isZero();
        assertThat(bookworm.rank("Debian:12")).isEqualTo(2);
        assertThat(bookworm.rank("Debian:13")).isZero();
        assertThat(bookworm.rank("Ubuntu:12")).isZero();
        assertThat(bookworm.rank(null)).isZero();
        assertThat(new DistroRelease("Alpine", "v3.20").rank("Alpine:v3.20")).isEqualTo(2);
        assertThat(rhel8.rank("Red Hat:enterprise_linux:8::baseos")).isEqualTo(1);
        assertThat(rhel8.rank("Red Hat:enterprise_linux:8::appstream")).isEqualTo(1);
        assertThat(rhel8.rank("Red Hat:rhel_eus:8.6::baseos")).isZero();
        assertThat(rhel8.rank("Red Hat:enterprise_linux:9::baseos")).isZero();
    }
}
