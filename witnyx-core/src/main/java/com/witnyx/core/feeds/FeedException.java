package com.witnyx.core.feeds;

import java.net.URI;
import java.time.Duration;

/** A public data source could not be used. Checked, so every caller decides what "incomplete" means. */
public class FeedException extends Exception {

    private final URI uri;
    private final boolean retryable;
    private final Duration retryAfter;

    public FeedException(URI uri, String message, boolean retryable, Duration retryAfter) {
        super(message);
        this.uri = uri;
        this.retryable = retryable;
        this.retryAfter = retryAfter;
    }

    public URI uri() {
        return uri;
    }

    public boolean retryable() {
        return retryable;
    }

    public Duration retryAfter() {
        return retryAfter;
    }
}
