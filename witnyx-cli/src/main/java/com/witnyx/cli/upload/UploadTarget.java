package com.witnyx.cli.upload;

import java.util.Objects;

/**
 * Where and as what an upload is filed: the key, the environment, the event and, when there is one, the commit and
 * where it came from ({@code --commit} or a variable's name). Every value has passed {@link UploadInputs#target}.
 *
 * <p>The key is a secret. {@link #toString()} leaves it out, so a target that ends up in a log or an exception
 * message does not leak it.
 */
public record UploadTarget(String key, String environment, String event, String commit, String commitSource) {

    private static final String PREFIX = "wxk_";
    private static final int PREFIX_LENGTH = 12;

    public UploadTarget {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(environment, "environment");
        Objects.requireNonNull(event, "event");
    }

    /**
     * The first 12 characters of a key that starts with {@code wxk_}, else null. The service stores and shows the same
     * 12 characters, so they may appear in a hint (Plan U, Global Constraints); the rest of the key never does.
     */
    public String keyPrefix() {
        return key.startsWith(PREFIX) && key.length() >= PREFIX_LENGTH ? key.substring(0, PREFIX_LENGTH) : null;
    }

    @Override
    public String toString() {
        return "UploadTarget[environment=" + environment + ", event=" + event + ", commit=" + commit
                + ", commitSource=" + commitSource + "]";
    }
}
