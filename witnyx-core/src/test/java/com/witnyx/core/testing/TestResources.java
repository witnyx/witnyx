package com.witnyx.core.testing;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads test fixtures from the classpath. Shared with other modules through the core test-jar. */
public final class TestResources {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private TestResources() {
    }

    public static String text(String classpathPath) {
        try (InputStream in = TestResources.class.getResourceAsStream(classpathPath)) {
            if (in == null) {
                throw new IllegalArgumentException("No test resource " + classpathPath);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static JsonNode json(String classpathPath) {
        try {
            return MAPPER.readTree(text(classpathPath));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static Path copyTo(String classpathPath, Path dir, String fileName) {
        try {
            Path target = dir.resolve(fileName);
            Files.writeString(target, text(classpathPath));
            return target;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
