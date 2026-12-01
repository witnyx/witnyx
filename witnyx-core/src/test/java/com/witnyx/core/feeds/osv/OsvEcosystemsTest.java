package com.witnyx.core.feeds.osv;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class OsvEcosystemsTest {

    @Test
    void matchesKnownEcosystemsToTheirPurlType() {
        assertThat(OsvEcosystems.compatible("Maven", "maven")).isTrue();
        assertThat(OsvEcosystems.compatible("PyPI", "pypi")).isTrue();
        assertThat(OsvEcosystems.compatible("crates.io", "cargo")).isTrue();
        assertThat(OsvEcosystems.compatible("Go", "golang")).isTrue();
    }

    @Test
    void rejectsAKnownEcosystemOfAnotherType() {
        assertThat(OsvEcosystems.compatible("npm", "pypi")).isFalse();
    }

    @Test
    void acceptsUnknownOrMissingEcosystems() {
        assertThat(OsvEcosystems.compatible("Debian:12", "deb")).isTrue();
        assertThat(OsvEcosystems.compatible(null, "maven")).isTrue();
    }
}
