package com.witnyx.core.policy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.LocalDate;

import static org.assertj.core.api.Assertions.assertThat;

class SupportUntilTest {

    @Test
    void aMonthRunsToItsLastDay() {
        assertThat(SupportUntil.parse("2031-12")).contains(new SupportUntil("2031-12", LocalDate.of(2031, 12, 31)));
        assertThat(SupportUntil.parse("2028-02")).contains(new SupportUntil("2028-02", LocalDate.of(2028, 2, 29)));
        assertThat(SupportUntil.parse("2027-02")).contains(new SupportUntil("2027-02", LocalDate.of(2027, 2, 28)));
    }

    @Test
    void aDayIsTheLastDayItself() {
        assertThat(SupportUntil.parse("2031-06-15"))
                .contains(new SupportUntil("2031-06-15", LocalDate.of(2031, 6, 15)));
    }

    @Test
    void surroundingSpacesAreIgnoredAndTheTextKeptWithoutThem() {
        assertThat(SupportUntil.parse("  2031-12 ")).contains(new SupportUntil("2031-12", LocalDate.of(2031, 12, 31)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "2031", "2031-13", "2031-00", "2031-1", "2031-02-30", "2031-12-32", "31-12",
            "+2031-12", "+999999999-12", "2031/12", "2031-12-31T00:00", "Dec 2031", "2031-12-1"})
    void anythingElseIsNoValue(String text) {
        assertThat(SupportUntil.parse(text)).isEmpty();
    }

    @Test
    void nullIsNoValue() {
        assertThat(SupportUntil.parse(null)).isEmpty();
    }

    @Test
    void anEndOfLifeOnTheLastDayComesBeforeTheEnd() {
        SupportUntil until = SupportUntil.parse("2031-12").orElseThrow();

        assertThat(until.comesBeforeEnd(LocalDate.of(2024, 6, 30))).isTrue();
        assertThat(until.comesBeforeEnd(LocalDate.of(2031, 12, 31))).isTrue();
        assertThat(until.comesBeforeEnd(LocalDate.of(2032, 1, 1))).isFalse();
    }

    @Test
    void thePeriodHasEndedOnlyAfterItsLastDay() {
        SupportUntil november = SupportUntil.parse("2026-11").orElseThrow();
        SupportUntil december = SupportUntil.parse("2026-12").orElseThrow();
        SupportUntil day = SupportUntil.parse("2026-12-05").orElseThrow();
        LocalDate today = LocalDate.of(2026, 12, 5);

        assertThat(november.hasEnded(today)).isTrue();
        assertThat(december.hasEnded(today)).isFalse();
        assertThat(day.hasEnded(today)).isFalse();
        assertThat(day.hasEnded(today.plusDays(1))).isTrue();
    }
}
