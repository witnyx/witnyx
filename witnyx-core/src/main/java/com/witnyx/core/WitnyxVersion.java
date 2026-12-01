package com.witnyx.core;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * The Witnyx version, written into the build by Maven resource filtering. It is read on first use, not when the
 * class loads, so nothing here can fail as an {@code Error} (Plan 4A ruling 11).
 */
public final class WitnyxVersion {

    /** The version once read; null until the first call of {@link #get()}. */
    private static volatile String version;

    private WitnyxVersion() {
    }

    public static String get() {
        String read = version;
        if (read == null) {
            read = load("version.properties");
            version = read; // two threads may both read it; they read the same text
        }
        return read;
    }

    /** The version in {@code resource}, next to this class; "unknown" when it is missing, unreadable or broken. */
    static String load(String resource) {
        try (InputStream in = WitnyxVersion.class.getResourceAsStream(resource)) {
            if (in == null) {
                return "unknown";
            }
            Properties properties = new Properties();
            properties.load(in);
            return properties.getProperty("version", "unknown");
        } catch (IOException | IllegalArgumentException e) {
            return "unknown"; // Properties.load throws IllegalArgumentException on a malformed escape
        }
    }
}
