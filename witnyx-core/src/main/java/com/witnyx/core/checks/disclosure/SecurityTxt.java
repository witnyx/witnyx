package com.witnyx.core.checks.disclosure;

import com.witnyx.core.feeds.SecurityTxtClient;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The parts of an RFC 9116 security.txt the disclosure check needs: the Contact values and the single Expires
 * date-time. Field names ignore case; comments and unknown fields are skipped. A PGP-signed file is unwrapped,
 * not verified. Problems are plain words without file content, so they are safe to print.
 *
 * @param expires null when Expires is missing, repeated or not an RFC 3339 date-time
 * @param problems empty when the file has a Contact and exactly one valid Expires; whether it has expired is
 *                 judged by the disclosure check
 */
public record SecurityTxt(List<String> contacts, OffsetDateTime expires, List<String> problems) {

    private static final Instant EARLIEST = Instant.parse("0000-01-01T00:00:00Z");
    private static final Instant LATEST = Instant.parse("+10000-01-01T00:00:00Z");
    private static final String SIGNED_HEADER = "-----BEGIN PGP SIGNED MESSAGE-----";
    private static final String SIGNATURE_HEADER = "-----BEGIN PGP SIGNATURE-----";

    public SecurityTxt {
        contacts = List.copyOf(contacts);
        problems = List.copyOf(problems);
    }

    /**
     * The parsed file, or null when there is no file. A text over {@link SecurityTxtClient#MAX_BYTES} is not parsed:
     * it has the single problem "larger than 32 KiB". One limit for a fetched file and a repository file.
     */
    public static SecurityTxt parseCapped(String text) {
        if (text == null) {
            return null;
        }
        if (text.getBytes(StandardCharsets.UTF_8).length > SecurityTxtClient.MAX_BYTES) {
            return new SecurityTxt(List.of(), null, List.of("larger than " + SecurityTxtClient.MAX_BYTES / 1024 + " KiB"));
        }
        return parse(text);
    }

    public static SecurityTxt parse(String text) {
        List<String> lines = lines(text);
        if (signed(lines)) {
            lines = unwrap(lines);
        }
        List<String> contacts = new ArrayList<>();
        List<String> expiresValues = new ArrayList<>();
        for (String raw : lines) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).strip();
            if (name.equals("contact") && !value.isEmpty()) {
                contacts.add(value);
            } else if (name.equals("expires")) {
                expiresValues.add(value);
            }
        }

        List<String> problems = new ArrayList<>();
        if (contacts.isEmpty()) {
            problems.add("no Contact field");
        }
        OffsetDateTime expires = null;
        if (expiresValues.isEmpty()) {
            problems.add("no Expires field");
        } else if (expiresValues.size() > 1) {
            problems.add("more than one Expires field");
        } else {
            try {
                expires = OffsetDateTime.parse(expiresValues.getFirst().toUpperCase(Locale.ROOT),
                        DateTimeFormatter.ISO_OFFSET_DATE_TIME);
                // A year past 9999 (ISO_OFFSET_DATE_TIME takes +10000-...) cannot be written as the report's
                // four-digit-year timestamp, so it counts as not RFC 3339 (the report schema's Expires pattern).
                // The report writes the instant in UTC, so the UTC year must fit too (an offset can carry it over).
                if (expires.getYear() < 0 || expires.getYear() > 9999
                        || expires.toInstant().isBefore(EARLIEST) || !expires.toInstant().isBefore(LATEST)) {
                    expires = null;
                    problems.add("Expires is not an RFC 3339 date-time");
                }
            } catch (DateTimeParseException e) {
                problems.add("Expires is not an RFC 3339 date-time");
            }
        }
        return new SecurityTxt(contacts, expires, problems);
    }

    private static List<String> lines(String text) {
        String body = text == null ? "" : text;
        if (!body.isEmpty() && body.charAt(0) == 0xFEFF) {
            body = body.substring(1);
        }
        return List.of(body.split("\r\n|\r|\n", -1));
    }

    private static boolean signed(List<String> lines) {
        return lines.stream()
                .map(String::strip)
                .filter(line -> !line.isEmpty())
                .findFirst()
                .map(SIGNED_HEADER::equals)
                .orElse(false);
    }

    /** The signed text: after the armour headers, before the signature, with dash-escaping undone (RFC 4880 §7.1). */
    private static List<String> unwrap(List<String> lines) {
        int i = 0;
        while (i < lines.size() && !lines.get(i).strip().equals(SIGNED_HEADER)) {
            i++;
        }
        i++;
        while (i < lines.size() && !lines.get(i).isBlank()) {
            i++; // armour headers such as "Hash: SHA512"
        }
        i++;
        List<String> out = new ArrayList<>();
        for (; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.strip().equals(SIGNATURE_HEADER)) {
                break;
            }
            out.add(line.startsWith("- ") ? line.substring(2) : line);
        }
        return out;
    }
}
