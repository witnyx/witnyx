package com.witnyx.core;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class ContactsTest {

    @Test
    void findsAnEmailAddressInText() {
        assertThat(Contacts.containsEmail("Jane Doe <jane@example.com>")).isTrue();
        assertThat(Contacts.containsEmail("Report vulnerabilities to security@example.org.")).isTrue();
        assertThat(Contacts.containsEmail("psirt@sub.example.co.uk")).isTrue();
    }

    @Test
    void aPinnedPackageIsNotAnEmailAddress() {
        assertThat(Contacts.containsEmail("lodash@4.17.21")).isFalse();
        assertThat(Contacts.containsEmail("build lodash@4.17.21")).isFalse();
        assertThat(Contacts.containsEmail("psirt@localhost")).isFalse();
        assertThat(Contacts.containsEmail("claude-code")).isFalse();
        assertThat(Contacts.containsEmail(null)).isFalse();
    }

    @Test
    void hostileInputIsSearchedInLinearTime() {
        String oneWord = "a".repeat(64 * 1024);
        String longLocalPart = "a".repeat(32 * 1024) + "@" + "1.".repeat(16 * 1024);

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThat(Contacts.containsEmail(oneWord)).isFalse());
        assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertThat(Contacts.containsEmail(longLocalPart)).isFalse());
    }

    @Test
    void findsAnAddressWrittenRightAfterAName() {
        assertThat(Contacts.containsEmail("Jane<jane@example.com>")).isTrue();
        assertThat(Contacts.containsEmail("Jane Doe <jane@example.com>")).isTrue();
    }
}
