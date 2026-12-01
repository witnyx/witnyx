package com.witnyx.core.error;

/** A failure the user can act on: it carries a stable code and, where possible, a hint. */
public class WitnyxException extends RuntimeException {

    private final ErrorCode code;
    private final String hint;
    private final boolean retryable;

    public WitnyxException(ErrorCode code, String message, String hint, boolean retryable) {
        this(code, message, hint, retryable, null);
    }

    public WitnyxException(ErrorCode code, String message, String hint, boolean retryable, Throwable cause) {
        super(message, cause);
        this.code = code;
        this.hint = hint;
        this.retryable = retryable;
    }

    public ErrorCode code() {
        return code;
    }

    public String hint() {
        return hint;
    }

    public boolean retryable() {
        return retryable;
    }
}
