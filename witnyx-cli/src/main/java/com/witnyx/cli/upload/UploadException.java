package com.witnyx.cli.upload;

/** An {@link UploadFailure} found while reading the inputs, thrown so the reader can stop at the first one. */
public final class UploadException extends RuntimeException {

    private final transient UploadFailure failure;

    public UploadException(UploadFailure failure) {
        super(failure.message(), null, false, false);
        this.failure = failure;
    }

    public UploadFailure failure() {
        return failure;
    }
}
