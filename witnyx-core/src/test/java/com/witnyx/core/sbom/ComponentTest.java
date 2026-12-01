package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ComponentTest {

    private static Component component(Purl purl) {
        return new Component("ref", "name", "1.0.0", purl, null, List.of(), Map.of());
    }

    @Test
    void canBeLookedUpOnlyWithAPackageUrlThatNamesAVersion() {
        assertThat(component(Purl.parse("pkg:npm/left-pad@1.3.0")).hasVersionedPurl()).isTrue();
        assertThat(component(Purl.parse("pkg:npm/left-pad")).hasVersionedPurl()).isFalse();
        assertThat(component(null).hasVersionedPurl()).isFalse();
    }
}
