package com.witnyx.core.error;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

/**
 * The error document (spec §10.3; Plan 3A ruling 15), written instead of a report when a run cannot complete
 * (exit code 2). Its shape is {@code schemas/error-v1.json}.
 */
@JsonPropertyOrder({"schema", "error"})
public record ErrorReport(String schema, Body error) {

    public static final String SCHEMA = "https://witnyx.dev/schemas/error/v1.json";

    /** {@code hint} is left out of the JSON when there is none. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({"code", "message", "hint", "retryable"})
    public record Body(String code, String message, String hint, boolean retryable) {
    }

    public static ErrorReport of(WitnyxException e) {
        String message = e.getMessage() == null || e.getMessage().isBlank() ? e.code().id() : e.getMessage();
        return new ErrorReport(SCHEMA, new Body(e.code().id(), message, e.hint(), e.retryable()));
    }
}
