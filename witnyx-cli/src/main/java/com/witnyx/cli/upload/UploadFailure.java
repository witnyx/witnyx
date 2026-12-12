package com.witnyx.cli.upload;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

/**
 * Why an upload was not recorded (Plan U rulings 2 and 12). {@code httpStatus}, {@code serviceCode} and
 * {@code serviceField} are null unless the service answered; {@code hint} may be null.
 */
public record UploadFailure(Reason reason, ErrorCode code, String message, String hint, boolean retryable,
                            Integer httpStatus, String serviceCode, String serviceField) {

    /** The upload document's {@code failure.reason}, and the gap each one leaves (null: not remembered). */
    public enum Reason {
        NO_SERVER("no_server", null),
        NO_KEY("no_key", null),
        BAD_INPUT("bad_input", null),
        SBOM("sbom", GapReason.OTHER),
        NETWORK("network", GapReason.NETWORK),
        /** The secure connection did not come up: not a network failure, and the contract has no gap name for it. */
        TLS("tls", GapReason.OTHER),
        TIMEOUT("timeout", GapReason.TIMEOUT),
        RATE_LIMITED("rate_limited", GapReason.RATE_LIMITED),
        REJECTED("rejected", GapReason.REJECTED),
        HTTP_STATUS("http_status", GapReason.HTTP_STATUS),
        INTERNAL("internal", GapReason.OTHER);

        private final String wire;
        private final GapReason gapReason;

        Reason(String wire, GapReason gapReason) {
            this.wire = wire;
            this.gapReason = gapReason;
        }

        public String wire() {
            return wire;
        }

        /** The gap this failure leaves; null when it is not remembered (ruling 6). */
        public GapReason gapReason() {
            return gapReason;
        }
    }

    /** A failure found before anything was sent, from the exception that found it. */
    public static UploadFailure local(Reason reason, WitnyxException e) {
        return new UploadFailure(reason, e.code(), e.getMessage(), e.hint(), e.retryable(), null, null, null);
    }
}
