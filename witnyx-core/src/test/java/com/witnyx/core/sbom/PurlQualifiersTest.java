package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PurlQualifiersTest {

    @Test
    void readsDistroAndEpochAsSyftWritesThem() {
        PurlQualifiers q = PurlQualifiers.parse("pkg:rpm/redhat/openssl-libs@1.1.1k-9.el8_7?arch=x86_64&epoch=1"
                + "&upstream=openssl-1.1.1k-9.el8_7.src.rpm&distro=rhel-8.7");

        assertThat(q).isEqualTo(new PurlQualifiers("rhel-8.7", "1"));
    }

    @Test
    void decodesPercentEncodingAndKeepsAPlusSign() {
        PurlQualifiers q = PurlQualifiers.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian%2D12%2Bx");

        assertThat(q.distro()).isEqualTo("debian-12+x");
        assertThat(PurlQualifiers.parse("pkg:deb/debian/openssl@3.0.11-1?distro=debian-12+x").distro())
                .isEqualTo("debian-12+x");
    }

    @Test
    void stopsAtTheSubpath() {
        assertThat(PurlQualifiers.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12#usr/lib?epoch=2"))
                .isEqualTo(new PurlQualifiers("debian-12", null));
        assertThat(PurlQualifiers.parse("pkg:golang/example.com/mod@v1.0.0#sub/dir?distro=debian-12"))
                .isEqualTo(PurlQualifiers.NONE);
    }

    @Test
    void readsKeysInAnyLetterCase() {
        assertThat(PurlQualifiers.parse("pkg:deb/debian/openssl@3.0.11-1?DISTRO=debian-12&Epoch=1"))
                .isEqualTo(new PurlQualifiers("debian-12", "1"));
    }

    @Test
    void leavesOutEmptyRepeatedUndecodableAndNonNumericValues() {
        assertThat(PurlQualifiers.parse("pkg:rpm/redhat/a@1?distro=&epoch=1&epoch=2")).isEqualTo(PurlQualifiers.NONE);
        assertThat(PurlQualifiers.parse("pkg:rpm/redhat/a@1?distro=%zz&epoch=x1")).isEqualTo(PurlQualifiers.NONE);
        assertThat(PurlQualifiers.parse("pkg:rpm/redhat/a@1?distro&=1&epoch")).isEqualTo(PurlQualifiers.NONE);
        assertThat(PurlQualifiers.parse("pkg:rpm/redhat/a@1")).isEqualTo(PurlQualifiers.NONE);
        assertThat(PurlQualifiers.parse(null)).isEqualTo(PurlQualifiers.NONE);
    }

    @Test
    void anUndecodableQualifierLeavesThePackageUrlValid() {
        assertThat(Purl.tryParse("pkg:rpm/redhat/a@1?distro=%zz")).contains(Purl.parse("pkg:rpm/redhat/a@1"));
    }

    @Test
    void putsTheEpochInFrontOfAnRpmOrDebianVersion() {
        PurlQualifiers epoch = new PurlQualifiers(null, "1");

        assertThat(epoch.fullVersion(Purl.parse("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7"))).isEqualTo("1:1.1.1k-9.el8_7");
        assertThat(epoch.fullVersion(Purl.parse("pkg:deb/debian/bsdutils@2.38.1-5"))).isEqualTo("1:2.38.1-5");
    }

    @Test
    void keepsTheVersionWhenItHasItsOwnEpochOrTheEpochIsZeroOrTheTypeHasNone() {
        assertThat(new PurlQualifiers(null, "1").fullVersion(Purl.parse("pkg:rpm/redhat/tar@2:1.34-6.el9")))
                .isEqualTo("2:1.34-6.el9");
        assertThat(new PurlQualifiers(null, "0").fullVersion(Purl.parse("pkg:rpm/redhat/tar@1.34-6.el9")))
                .isEqualTo("1.34-6.el9");
        assertThat(new PurlQualifiers(null, "1").fullVersion(Purl.parse("pkg:npm/lodash@4.17.21")))
                .isEqualTo("4.17.21");
        assertThat(PurlQualifiers.NONE.fullVersion(Purl.parse("pkg:rpm/redhat/tar@1.34-6.el9")))
                .isEqualTo("1.34-6.el9");
        assertThat(new PurlQualifiers(null, "1").fullVersion(Purl.parse("pkg:rpm/redhat/tar"))).isNull();
    }
}
