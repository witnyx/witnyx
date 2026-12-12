package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class CycloneDxGraphTest {

    @Test
    void aRefIsListedWhenADependencyEntryHasIt() {
        CycloneDxGraph graph = new CycloneDxGraph(Set.of("a", "b", "c"));

        assertThat(graph.listed("b")).isTrue();
        assertThat(graph.listed("d")).isFalse();
        assertThat(graph.listed(null)).isFalse();
    }

    /**
     * Issue #19: an immutable set probes slot after slot for refs that share a hash code, so 131,072 of them took
     * about half a minute to keep and look up. A hash set keeps them in a tree.
     */
    @Test
    void refsThatShareAHashCodeAreKeptAndLookedUpInTimeInProportionToThem() {
        List<String> refs = CollidingStrings.of(17);
        Set<String> listed = new LinkedHashSet<>(refs);

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            CycloneDxGraph graph = new CycloneDxGraph(listed);
            assertThat(refs).allMatch(graph::listed);
            assertThat(graph.listed("Aa".repeat(16) + "Ab")).isFalse();
        });
    }
}
