package com.witnyx.cli.upload;

import java.time.Instant;
import java.util.Objects;

/**
 * One upload that was not recorded, remembered until an upload with the same key succeeds (spec §9; Plan U ruling
 * 6). {@code commit} is null when there was none. {@link UploadRules#validGap} says whether the contract accepts it.
 */
public record Gap(Instant failedAt, String environment, String event, String commit, GapReason reason) {

    public Gap {
        Objects.requireNonNull(failedAt, "failedAt");
        Objects.requireNonNull(environment, "environment");
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(reason, "reason");
    }
}
