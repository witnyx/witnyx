package com.witnyx.core.testing;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

class GoldenTest {

    @BeforeEach
    void notInUpdateMode() {
        assumeFalse(Boolean.getBoolean(Golden.UPDATE_PROPERTY), "these tests check comparing, not updating");
    }

    @Test
    void passesWhenTheTextMatches() {
        Golden.assertMatches("golden\n", "golden/self-test.txt");
    }

    @Test
    void failsWhenTheTextDiffers() {
        assertThatThrownBy(() -> Golden.assertMatches("golden", "golden/self-test.txt"))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("golden/self-test.txt");
    }

    @Test
    void namesTheUpdateSwitchWhenTheFileIsMissing() {
        assertThatThrownBy(() -> Golden.assertMatches("x", "golden/missing.txt"))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("golden file missing: src/test/resources/golden/missing.txt")
                .hasMessageContaining("-Dwitnyx.golden.update=true");
    }
}
