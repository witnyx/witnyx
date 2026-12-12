package com.witnyx.cli.upload;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/** Why an upload was not recorded, and which failures leave a gap (Plan U rulings 6 and 12). */
class UploadFailureTest {

    @Test
    void localCopiesTheExceptionsCodeMessageHintAndRetryable() {
        WitnyxException e = new WitnyxException(ErrorCode.SBOM_PARSE, "bom.json is not valid JSON.",
                "Generate the SBOM again.", true);

        UploadFailure failure = UploadFailure.local(UploadFailure.Reason.SBOM, e);

        assertThat(failure).isEqualTo(new UploadFailure(UploadFailure.Reason.SBOM, ErrorCode.SBOM_PARSE,
                "bom.json is not valid JSON.", "Generate the SBOM again.", true, null, null, null));
    }

    @Test
    void localKeepsAMissingHintMissingAndLeavesTheServiceFieldsNull() {
        WitnyxException e = new WitnyxException(ErrorCode.CONFIG, "WITNYX_API_KEY is not set.",
                null, false);

        UploadFailure failure = UploadFailure.local(UploadFailure.Reason.NO_KEY, e);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.NO_KEY);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo("WITNYX_API_KEY is not set.");
        assertThat(failure.hint()).isNull();
        assertThat(failure.retryable()).isFalse();
        assertThat(failure.httpStatus()).isNull();
        assertThat(failure.serviceCode()).isNull();
        assertThat(failure.serviceField()).isNull();
    }

    @Test
    void theReasonsAreTheUploadDocumentsInItsOrder() {
        assertThat(Arrays.stream(UploadFailure.Reason.values()).map(UploadFailure.Reason::wire))
                .containsExactly("no_server", "no_key", "bad_input", "sbom", "network", "tls", "timeout",
                        "rate_limited", "rejected", "http_status", "internal");
    }

    @ParameterizedTest
    @CsvSource({
            "NO_SERVER,    no_server,    ",
            "NO_KEY,       no_key,       ",
            "BAD_INPUT,    bad_input,    ",
            "SBOM,         sbom,         other",
            "NETWORK,      network,      network",
            "TLS,          tls,          other",
            "TIMEOUT,      timeout,      timeout",
            "RATE_LIMITED, rate_limited, rate_limited",
            "REJECTED,     rejected,     rejected",
            "HTTP_STATUS,  http_status,  http_status",
            "INTERNAL,     internal,     other"})
    void eachReasonLeavesTheGapOfRuling6(UploadFailure.Reason reason, String wire, String gap) {
        assertThat(reason.wire()).isEqualTo(wire);
        assertThat(reason.gapReason()).isEqualTo(gap == null ? null : GapReason.fromWire(gap).orElseThrow());
    }

    @Test
    void anUploadExceptionCarriesItsFailureAndItsMessageWithoutAStackTrace() {
        UploadFailure failure = new UploadFailure(UploadFailure.Reason.BAD_INPUT, ErrorCode.CONFIG,
                "--env is not an environment the service accepts.", null, false, null, null, null);

        UploadException e = new UploadException(failure);

        assertThat(e.failure()).isSameAs(failure);
        assertThat(e).hasMessage("--env is not an environment the service accepts.").hasNoCause();
        assertThat(e.getStackTrace()).isEmpty();
    }
}
