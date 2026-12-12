package com.witnyx.core.feeds.osv;

import com.witnyx.core.feeds.osv.DistroRelease.Fit;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class DistroReleaseTest {

    private static final Purl DEB = Purl.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2");
    private static final Purl UBUNTU = Purl.parse("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10");
    private static final Purl APK = Purl.parse("pkg:apk/alpine/openssl@3.3.0-r0");
    private static final Purl RPM = Purl.parse("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7");
    private static final Purl ALMA = Purl.parse("pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7");

    private static Optional<DistroRelease> of(Purl purl, String distro) {
        return DistroRelease.of(purl, new PurlQualifiers(distro, null));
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

    /** Issue #69: rocky-linux is OSV's namespace for Rocky Linux, and OSV's own distro value says rocky-linux-8. */
    @Test
    void readsRockyLinuxAsOsvSpellsIt() {
        Purl rocky = Purl.parse("pkg:rpm/rocky-linux/openssl@1.1.1k-9.el8_7");

        assertThat(of(rocky, "rocky-linux-8")).contains(new DistroRelease("Rocky Linux", "8"));
        assertThat(of(rocky, "rocky-9.3")).contains(new DistroRelease("Rocky Linux", "9"));
        assertThat(of(rocky, "8.7")).contains(new DistroRelease("Rocky Linux", "8"));
        assertThat(of(Purl.parse("pkg:rpm/openssl@1.1.1k-9.el8_7"), "rocky-linux-8"))
                .contains(new DistroRelease("Rocky Linux", "8"));
    }

    /** Issue #69: without distro, the namespace still names the distribution, with no release. */
    @Test
    void readsTheDistributionAloneFromTheNamespaceOrAnUnknownRelease() {
        assertThat(of(ALMA, null)).contains(new DistroRelease("AlmaLinux", null));
        assertThat(of(DEB, null)).contains(new DistroRelease("Debian", null));
        assertThat(of(DEB, " ")).contains(new DistroRelease("Debian", null));
        assertThat(of(DEB, "debian-sid")).contains(new DistroRelease("Debian", null));
        assertThat(of(APK, "alpine-edge")).contains(new DistroRelease("Alpine", null));
        assertThat(of(UBUNTU, "ubuntu-22")).contains(new DistroRelease("Ubuntu", null));
        assertThat(of(RPM, "rhel")).contains(new DistroRelease("Red Hat", null));
    }

    /** Issue #69: a namespace and a distro that name two distributions leave the doubt, so every entry is read. */
    @Test
    void readsNothingWhenTheNamespaceAndDistroDisagree() {
        assertThat(of(DEB, "ubuntu-22.04")).isEmpty();
        assertThat(of(DEB, "jammy")).isEmpty();
        assertThat(of(UBUNTU, "bookworm")).isEmpty();
        assertThat(of(ALMA, "rocky-8.7")).isEmpty();
        // A namespace Witnyx does not know leaves the distro to say it.
        assertThat(of(Purl.parse("pkg:deb/foo/openssl@1.0-1"), "ubuntu-22.04"))
                .contains(new DistroRelease("Ubuntu", "22.04"));
    }

    @Test
    void needsADistribution() {
        assertThatNullPointerException().isThrownBy(() -> new DistroRelease(null, "12"));
    }

    @Test
    void readsNothingItDoesNotKnow() {
        assertThat(of(DEB, "unstable")).isEmpty();
        assertThat(of(RPM, "sles-15.5")).isEmpty();
        assertThat(of(Purl.parse("pkg:rpm/opensuse/curl@8.0-1.1"), "opensuse-leap-15.5")).isEmpty();
        assertThat(of(Purl.parse("pkg:rpm/opensuse/curl@8.0-1.1"), null)).isEmpty();
        assertThat(of(Purl.parse("pkg:npm/lodash@4.17.21"), "12")).isEmpty();
        assertThat(of(Purl.parse("pkg:npm/lodash@4.17.21"), null)).isEmpty();
        assertThat(of(APK, "edge")).isEmpty();
    }

    /** The release itself before its variants: today's ranks 2 and 1. */
    @Test
    void fitsTheReleaseItselfAndItsVariants() {
        DistroRelease jammy = new DistroRelease("Ubuntu", "22.04");
        DistroRelease rhel8 = new DistroRelease("Red Hat", "8");

        assertThat(jammy.fit("Ubuntu:22.04:LTS")).isEqualTo(Fit.RELEASE);
        assertThat(jammy.fit("ubuntu:22.04:lts")).isEqualTo(Fit.RELEASE);
        assertThat(jammy.fit("Ubuntu:Pro:22.04:LTS")).isEqualTo(Fit.VARIANT);
        assertThat(jammy.fit("Ubuntu:Pro:FIPS-updates:22.04:LTS")).isEqualTo(Fit.VARIANT);
        assertThat(new DistroRelease("Debian", "12").fit("Debian:12")).isEqualTo(Fit.RELEASE);
        assertThat(new DistroRelease("Alpine", "v3.20").fit("Alpine:v3.20")).isEqualTo(Fit.RELEASE);
        assertThat(new DistroRelease("AlmaLinux", "8").fit("AlmaLinux:8")).isEqualTo(Fit.RELEASE);
        assertThat(rhel8.fit("Red Hat:enterprise_linux:8::baseos")).isEqualTo(Fit.VARIANT);
        assertThat(rhel8.fit("Red Hat:enterprise_linux:8::appstream")).isEqualTo(Fit.VARIANT);
    }

    /**
     * Issue #69: an ecosystem whose every release is another one. Debian, Red Hat, Rocky Linux and AlmaLinux compare
     * by major version; a release is a part shaped like a version.
     */
    @Test
    void fitsOtherReleasesAndOtherDistributions() {
        DistroRelease alma8 = new DistroRelease("AlmaLinux", "8");
        DistroRelease jammy = new DistroRelease("Ubuntu", "22.04");
        DistroRelease rhel8 = new DistroRelease("Red Hat", "8");
        DistroRelease bookworm = new DistroRelease("Debian", "12");

        assertThat(alma8.fit("AlmaLinux:9")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(alma8.fit("AlmaLinux:10")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(alma8.fit("Rocky Linux:8")).isEqualTo(Fit.OTHER_DISTRIBUTION);
        assertThat(jammy.fit("Ubuntu:24.04:LTS")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(jammy.fit("Ubuntu:20.04:LTS")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(jammy.fit("Ubuntu:Pro:18.04:LTS")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(bookworm.fit("Debian:13")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(bookworm.fit("Debian:11")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(bookworm.fit("Ubuntu:12")).isEqualTo(Fit.OTHER_DISTRIBUTION);
        assertThat(rhel8.fit("Red Hat:enterprise_linux:9::baseos")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(rhel8.fit("Red Hat:hummingbird:1")).isEqualTo(Fit.OTHER_RELEASE);
        assertThat(new DistroRelease("Alpine", "v3.20").fit("Alpine:v3.21")).isEqualTo(Fit.OTHER_RELEASE);
    }

    /** Issue #69: a release with the same major version, but not the release itself or a variant of it. */
    @Test
    void fitsAMinorReleaseStreamOfTheSameMajorVersion() {
        DistroRelease rhel8 = new DistroRelease("Red Hat", "8");
        DistroRelease rhel10 = new DistroRelease("Red Hat", "10");

        assertThat(rhel8.fit("Red Hat:rhel_eus:8.6::baseos")).isEqualTo(Fit.SAME_MAJOR);
        assertThat(rhel8.fit("Red Hat:rhel_tus:8.8::appstream")).isEqualTo(Fit.SAME_MAJOR);
        assertThat(rhel10.fit("Red Hat:enterprise_linux:10.1")).isEqualTo(Fit.SAME_MAJOR);
        assertThat(of(RPM, "rhel-10.1").orElseThrow().fit("Red Hat:enterprise_linux:10.1")).isEqualTo(Fit.SAME_MAJOR);
        assertThat(of(RPM, "rhel-10.0").orElseThrow().fit("Red Hat:enterprise_linux:10.1")).isEqualTo(Fit.SAME_MAJOR);
        assertThat(new DistroRelease("Debian", "12").fit("Debian:12.7")).isEqualTo(Fit.SAME_MAJOR);
        // Ubuntu and Alpine compare the whole release: 22.10 is another release than 22.04.
        assertThat(new DistroRelease("Ubuntu", "22.04").fit("Ubuntu:22.10")).isEqualTo(Fit.OTHER_RELEASE);
    }

    @Test
    void fitsWhatItCannotPlaceAsUnknown() {
        DistroRelease bookworm = new DistroRelease("Debian", "12");

        assertThat(bookworm.fit(null)).isEqualTo(Fit.UNKNOWN);
        assertThat(bookworm.fit("Maven")).isEqualTo(Fit.UNKNOWN);
        assertThat(bookworm.fit("openSUSE:Leap 15.5")).isEqualTo(Fit.UNKNOWN);
        assertThat(bookworm.fit("Debian")).isEqualTo(Fit.UNKNOWN);
        assertThat(new DistroRelease("Red Hat", "8").fit("Red Hat:enterprise_linux")).isEqualTo(Fit.UNKNOWN);
        // A known distribution that names no release, even another one, leaves the doubt.
        assertThat(bookworm.fit("Ubuntu")).isEqualTo(Fit.UNKNOWN);
        assertThat(new DistroRelease("AlmaLinux", "8").fit("Rocky Linux:")).isEqualTo(Fit.UNKNOWN);
        // The release is not known: every entry of the distribution fits as unknown.
        assertThat(new DistroRelease("Debian", null).fit("Debian:12")).isEqualTo(Fit.UNKNOWN);
        assertThat(new DistroRelease("Debian", null).fit("Ubuntu:22.04:LTS")).isEqualTo(Fit.OTHER_DISTRIBUTION);
    }

    /**
     * Issue #69: read drops other releases and other distributions, then keeps the release's own entries if any,
     * else its variants if any, else all that is left.
     */
    @Test
    void readsTheReleaseBeforeItsVariantsAfterDroppingOtherReleases() {
        DistroRelease jammy = new DistroRelease("Ubuntu", "22.04");
        DistroRelease rhel8 = new DistroRelease("Red Hat", "8");
        Function<String, String> itself = Function.identity();

        assertThat(jammy.read(List.of("Ubuntu:Pro:22.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Maven"),
                itself)).containsExactly("Ubuntu:22.04:LTS");
        assertThat(jammy.read(List.of("Ubuntu:24.04:LTS", "Ubuntu:Pro:22.04:LTS", "Ubuntu:Pro:FIPS:22.04:LTS"),
                itself)).containsExactly("Ubuntu:Pro:22.04:LTS", "Ubuntu:Pro:FIPS:22.04:LTS");
        assertThat(rhel8.read(List.of("Red Hat:rhel_eus:8.6::baseos", "Red Hat:enterprise_linux:9::baseos",
                "Red Hat:enterprise_linux:8::baseos"), itself)).containsExactly("Red Hat:enterprise_linux:8::baseos");
        assertThat(rhel8.read(List.of("Red Hat:rhel_eus:8.6::baseos", "Red Hat:enterprise_linux:9::baseos", "npm"),
                itself)).containsExactly("Red Hat:rhel_eus:8.6::baseos", "npm");
        assertThat(new DistroRelease("AlmaLinux", "8").read(List.of("AlmaLinux:9", "AlmaLinux:10", "Rocky Linux:8"),
                itself)).isEmpty();
        assertThat(jammy.read(List.<String>of(), itself)).isEmpty();
    }
}
