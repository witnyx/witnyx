package com.witnyx.core.report;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** The JSON Schemas of the public contract (spec §10.3, §12.4), bundled with the library. */
public final class Schemas {

    public static final List<String> NAMES = List.of("report", "error", "config", "init", "help", "upload", "diff", "vex");

    private Schemas() {
    }

    /** The class-path resource of a schema, e.g. {@code /com/witnyx/core/schemas/report-v1.json}. */
    public static String resource(String name) {
        if (!NAMES.contains(name)) {
            throw new IllegalArgumentException("Unknown schema '" + name + "'; expected one of "
                    + String.join(", ", NAMES) + ".");
        }
        return "/com/witnyx/core/schemas/" + name + "-v1.json";
    }

    /** The schema text, exactly as bundled. */
    public static String get(String name) {
        String resource = resource(name);
        try (InputStream in = Schemas.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("The bundled schema " + resource + " is missing.");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the bundled schema " + resource, e);
        }
    }
}
