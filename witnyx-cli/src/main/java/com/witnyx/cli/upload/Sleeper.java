package com.witnyx.cli.upload;

import java.time.Duration;

/**
 * How the upload waits: between retries (Task 4) and between tries of the gap file's lock (Task 3). Production code
 * passes {@code Thread::sleep}; tests pass one that records the waits, so no test sleeps for real.
 */
@FunctionalInterface
public interface Sleeper {

    void sleep(Duration duration) throws InterruptedException;
}
