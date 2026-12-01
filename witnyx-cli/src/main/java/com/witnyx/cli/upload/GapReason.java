package com.witnyx.cli.upload;

import java.util.Arrays;
import java.util.Optional;

/** Why an upload that failed was not recorded: the {@code reason} of a gap (upload contract, version 1). */
public enum GapReason {
    NETWORK("network"),
    TIMEOUT("timeout"),
    HTTP_STATUS("http_status"),
    RATE_LIMITED("rate_limited"),
    REJECTED("rejected"),
    OTHER("other");

    private final String wire;

    GapReason(String wire) {
        this.wire = wire;
    }

    /** The name in the contract. */
    public String wire() {
        return wire;
    }

    /** The reason with this contract name; empty for any other string. */
    public static Optional<GapReason> fromWire(String wire) {
        return Arrays.stream(values()).filter(r -> r.wire.equals(wire)).findFirst();
    }
}
