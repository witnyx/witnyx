package com.witnyx.core;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WitnyxVersionTest {

    @Test
    void versionComesFromTheBuild() {
        assertThat(WitnyxVersion.get()).matches("\\d+\\.\\d+\\.\\d+.*");
    }

    @Test
    void aMissingVersionFileGivesUnknown() {
        assertThat(WitnyxVersion.load("missing.properties")).isEqualTo("unknown");
        assertThat(WitnyxVersion.load("version.properties")).isEqualTo(WitnyxVersion.get());
    }
}
