package com.witnyx.core.feeds;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/** The whole-run time budget (spec §6, {@code --timeout}). {@link #NONE} never expires. */
public final class Deadline {

    public static final Deadline NONE = new Deadline(null, null, null);

    private final Clock clock;
    private final Instant end;
    private final Duration budget;

    private Deadline(Clock clock, Instant end, Duration budget) {
        this.clock = clock;
        this.end = end;
        this.budget = budget;
    }

    public static Deadline after(Duration budget, Clock clock) {
        return new Deadline(clock, clock.instant().plus(budget), budget);
    }

    public boolean expired() {
        return end != null && !clock.instant().isBefore(end);
    }

    /** The time left, at most {@code cap}; {@code cap} itself when there is no deadline. Never negative. */
    public Duration remaining(Duration cap) {
        if (end == null) {
            return cap;
        }
        Duration left = Duration.between(clock.instant(), end);
        if (left.isNegative()) {
            return Duration.ZERO;
        }
        return left.compareTo(cap) < 0 ? left : cap;
    }

    public String exceededMessage() {
        return "time budget of " + (budget == null ? 0 : budget.toSeconds()) + " s exceeded";
    }
}
