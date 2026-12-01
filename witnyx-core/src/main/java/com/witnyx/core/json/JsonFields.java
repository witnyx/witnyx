package com.witnyx.core.json;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;

/** Null-safe helpers for reading loosely structured JSON. */
public final class JsonFields {

    private JsonFields() {
    }

    /** The trimmed text of {@code field}, or null when it is missing, not text, or blank. */
    public static String textOrNull(JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual()) {
            return null;
        }
        String text = value.asText().trim();
        return text.isEmpty() ? null : text;
    }

    /** The non-blank text elements of a JSON array; empty for anything else. */
    public static List<String> texts(JsonNode array) {
        List<String> out = new ArrayList<>();
        if (array == null) {
            return out;
        }
        for (JsonNode element : array) {
            if (element.isTextual() && !element.asText().isBlank()) {
                out.add(element.asText().trim());
            }
        }
        return out;
    }
}
