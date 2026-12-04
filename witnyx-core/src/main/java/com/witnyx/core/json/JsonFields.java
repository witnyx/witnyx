package com.witnyx.core.json;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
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

    /**
     * "{@code sourceName} is not valid JSON: see line L, column C." Jackson's own message is left out because it
     * repeats text from the file, and a file that is not JSON, such as a token file named by mistake or by an agent,
     * may hold a secret (audit 2026-12-02).
     */
    public static String notValidJson(String sourceName, IOException e) {
        JsonLocation where = e instanceof JsonProcessingException parse ? parse.getLocation() : null;
        if (where == null || where.getLineNr() < 1) {
            return sourceName + " is not valid JSON.";
        }
        return sourceName + " is not valid JSON: see line " + where.getLineNr()
                + (where.getColumnNr() < 1 ? "." : ", column " + where.getColumnNr() + ".");
    }
}
