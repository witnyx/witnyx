package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/** A gap's {@code reason} uses the contract's six names, and nothing else reads as one (upload contract, version 1). */
class GapReasonTest {

    @Test
    void theWireNamesAreTheContracts() {
        assertThat(Arrays.stream(GapReason.values()).map(GapReason::wire))
                .containsExactly("network", "timeout", "http_status", "rate_limited", "rejected", "other");
    }

    @ParameterizedTest
    @EnumSource(GapReason.class)
    void fromWireReadsBackEveryReason(GapReason reason) {
        assertThat(GapReason.fromWire(reason.wire())).contains(reason);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "null", "unknown", "Network", "NETWORK", "rate-limited", "http status",
            " network", "network ", "OTHER"})
    void fromWireIsEmptyForAnyOtherString(String wire) {
        assertThat(GapReason.fromWire(wire)).isEmpty();
    }

    @Test
    void fromWireIsEmptyForNull() {
        assertThat(GapReason.fromWire(null)).isEmpty();
    }
}
