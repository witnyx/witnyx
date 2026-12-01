package com.witnyx.core.checks.disclosure;

import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityTxtTest {

    @Test
    void readsAValidFile() {
        SecurityTxt txt = SecurityTxt.parse("Contact: mailto:security@example.com\nExpires: 2027-05-20T00:00:00Z\n");

        assertThat(txt.contacts()).containsExactly("mailto:security@example.com");
        assertThat(txt.expires()).isEqualTo(OffsetDateTime.parse("2027-05-20T00:00:00Z"));
        assertThat(txt.problems()).isEmpty();
    }

    @Test
    void fieldNamesIgnoreCaseAndCommentsAndCrlfAreSkipped() {
        SecurityTxt txt = SecurityTxt.parse("# Our policy\r\ncontact: https://example.com/security\r\n"
                + "CONTACT: mailto:a@example.com\r\nPolicy: https://example.com/policy\r\n"
                + "expires: 2027-05-20t10:00:00+02:00\r\n");

        assertThat(txt.contacts()).containsExactly("https://example.com/security", "mailto:a@example.com");
        assertThat(txt.expires()).isEqualTo(OffsetDateTime.parse("2027-05-20T10:00:00+02:00"));
        assertThat(txt.problems()).isEmpty();
    }

    @Test
    void listsEveryProblem() {
        SecurityTxt txt = SecurityTxt.parse("Policy: https://example.com/policy\n");

        assertThat(txt.contacts()).isEmpty();
        assertThat(txt.expires()).isNull();
        assertThat(txt.problems()).containsExactly("no Contact field", "no Expires field");
    }

    @Test
    void needsExactlyOneExpiresField() {
        assertThat(SecurityTxt.parse("Contact: mailto:a@example.com\nExpires: 2027-05-20T00:00:00Z\n"
                + "Expires: 2027-06-20T00:00:00Z\n").problems()).containsExactly("more than one Expires field");
    }

    @Test
    void anExpiresYearBeyondFourDigitsIsInvalid() {
        SecurityTxt txt = SecurityTxt.parse("Contact: mailto:a@example.com\nExpires: +10000-01-01T00:00:00Z\n");

        assertThat(txt.expires()).isNull();
        assertThat(txt.problems()).containsExactly("Expires is not an RFC 3339 date-time");
    }

    @Test
    void anExpiresInstantOutsideYearsZeroToNineThousandNineHundredNinetyNineInUtcIsInvalid() {
        for (String value : List.of("9999-12-31T23:59:59-01:00", "0000-01-01T00:30:00+01:00")) {
            SecurityTxt txt = SecurityTxt.parse("Contact: mailto:a@example.com\nExpires: " + value + "\n");

            assertThat(txt.expires()).as(value).isNull();
            assertThat(txt.problems()).as(value).containsExactly("Expires is not an RFC 3339 date-time");
        }
    }

    @Test
    void anExpiresInstantInsideTheUtcRangeKeepsItsOffset() {
        assertThat(SecurityTxt.parse("Contact: mailto:a@example.com\nExpires: 9999-12-31T23:59:59+00:00\n").problems())
                .isEmpty();
        assertThat(SecurityTxt.parse("Contact: mailto:a@example.com\nExpires: 0000-01-01T01:00:00+01:00\n").problems())
                .isEmpty();
    }

    @Test
    void expiresMustBeAFullDateTime() {
        SecurityTxt txt = SecurityTxt.parse("Contact: mailto:a@example.com\nExpires: 2027-05-20\n");

        assertThat(txt.expires()).isNull();
        assertThat(txt.problems()).containsExactly("Expires is not an RFC 3339 date-time");
    }

    @Test
    void anEmptyContactDoesNotCount() {
        assertThat(SecurityTxt.parse("Contact:\nExpires: 2027-05-20T00:00:00Z\n").problems())
                .containsExactly("no Contact field");
    }

    @Test
    void unwrapsAPgpSignedFileWithoutVerifyingIt() {
        SecurityTxt txt = SecurityTxt.parse("""
                -----BEGIN PGP SIGNED MESSAGE-----
                Hash: SHA512

                Contact: mailto:security@example.com
                - Expires: 2027-05-20T00:00:00Z
                -----BEGIN PGP SIGNATURE-----

                iQIzBAEBCgAdFiEEexample
                Contact: mailto:not-in-the-signed-text@example.com
                -----END PGP SIGNATURE-----
                """);

        assertThat(txt.contacts()).containsExactly("mailto:security@example.com");
        assertThat(txt.expires()).isEqualTo(OffsetDateTime.parse("2027-05-20T00:00:00Z"));
        assertThat(txt.problems()).isEmpty();
    }

    @Test
    void ignoresAByteOrderMark() {
        SecurityTxt txt = SecurityTxt.parse((char) 0xFEFF + "Contact: mailto:a@example.com\nExpires: 2027-05-20T00:00:00Z\n");

        assertThat(txt.contacts()).containsExactly("mailto:a@example.com");
    }
}
