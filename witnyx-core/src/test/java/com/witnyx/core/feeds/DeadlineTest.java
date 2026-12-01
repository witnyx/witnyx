package com.witnyx.core.feeds;

import com.witnyx.core.testing.MutableClock;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class DeadlineTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-14T09:12:03Z"));

    @Test
    void countsDownAndExpires() {
        Deadline deadline = Deadline.after(Duration.ofSeconds(10), clock);

        assertThat(deadline.remaining(Duration.ofSeconds(30))).isEqualTo(Duration.ofSeconds(10));
        assertThat(deadline.remaining(Duration.ofSeconds(3))).isEqualTo(Duration.ofSeconds(3));
        clock.advance(Duration.ofSeconds(10));
        assertThat(deadline.expired()).isTrue();
        assertThat(deadline.remaining(Duration.ofSeconds(30))).isEqualTo(Duration.ZERO);
        assertThat(deadline.exceededMessage()).isEqualTo("time budget of 10 s exceeded");
    }

    @Test
    void noneNeverExpires() {
        assertThat(Deadline.NONE.expired()).isFalse();
        assertThat(Deadline.NONE.remaining(Duration.ofSeconds(30))).isEqualTo(Duration.ofSeconds(30));
    }
}
