package com.witnyx.core.report;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ResultTest {

    @Test
    void aTriggeredRuleIsAFailureEvenWhenTheRunIsIncomplete() {
        assertThat(Result.statusOf(true, true)).isEqualTo("fail");
        assertThat(Result.statusOf(true, false)).isEqualTo("fail");
        assertThat(Result.statusOf(false, false)).isEqualTo("incomplete");
        assertThat(Result.statusOf(false, true)).isEqualTo("pass");
    }

    @Test
    void refusesAnUnknownStatus() {
        assertThatThrownBy(() -> new Result("passed", true, List.of(), List.of(), 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("passed");
    }
}
