package com.witnyx.cli.upload;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Set;
import java.util.regex.Pattern;

/** The values and caps of the upload contract (version 1) that the CLI checks before it sends anything. */
public final class UploadRules {

    public static final int UPLOAD_VERSION = 1;
    public static final Pattern ENVIRONMENT = Pattern.compile("[a-z0-9][a-z0-9-]{0,31}");
    public static final Set<String> EVENTS = Set.of("deploy", "release");
    public static final Pattern COMMIT = Pattern.compile("[0-9a-f]{7,64}");
    public static final String CLIENT_NAME = "witnyx";
    public static final Pattern CLIENT_VERSION = Pattern.compile("[0-9A-Za-z.+-]{1,32}");
    public static final int MAX_GAPS = 100;
    public static final int SBOM_CAP = 50 * 1024 * 1024;
    public static final int REPORT_CAP = 8 * 1024 * 1024;
    public static final int METADATA_CAP = 64 * 1024;
    public static final String REPORT_SCHEMA = "https://witnyx.dev/schemas/report/v1.json";

    /** Years 0 to 9999 only: the contract's instants have four year digits. */
    private static final Instant FIRST = Instant.parse("0000-01-01T00:00:00Z");
    private static final Instant LAST = Instant.parse("9999-12-31T23:59:59.999Z");
    private static final DateTimeFormatter INSTANT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private UploadRules() {
    }

    /** {@code at} in UTC with exactly three fraction digits, for example {@code 2026-11-18T10:00:00.000Z}. */
    public static String instant(Instant at) {
        if (at.isBefore(FIRST) || at.isAfter(LAST)) {
            throw new IllegalArgumentException("outside the years 0000 to 9999: " + at);
        }
        return INSTANT.format(at);
    }

    /** Whether the contract accepts {@code gap} in {@code gaps}. */
    public static boolean validGap(Gap gap) {
        return !gap.failedAt().isBefore(FIRST) && !gap.failedAt().isAfter(LAST)
                && ENVIRONMENT.matcher(gap.environment()).matches()
                && EVENTS.contains(gap.event())
                && (gap.commit() == null || COMMIT.matcher(gap.commit()).matches());
    }
}
