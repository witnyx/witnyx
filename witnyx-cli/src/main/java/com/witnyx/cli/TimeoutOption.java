package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import picocli.CommandLine.Option;

import java.time.Duration;

/**
 * {@code --timeout} for {@code check}, {@code cache update} and {@code mcp}: one description and one check (Plan 4A
 * ruling 3). Public, with {@link #budget()}, because {@code mcp} lives in its own package (Plan 5 ruling 1).
 */
public final class TimeoutOption {

    @Option(names = "--timeout", paramLabel = "SECONDS", defaultValue = "120",
            description = "Time budget in seconds (default: ${DEFAULT-VALUE}).")
    int seconds;

    /** The time budget, after checking that it is at least one second. */
    public Duration budget() {
        if (seconds < 1) {
            throw new WitnyxException(ErrorCode.CONFIG, "--timeout must be at least 1 second.",
                    "Use a whole number of seconds, for example --timeout 120.", false);
        }
        return Duration.ofSeconds(seconds);
    }
}
