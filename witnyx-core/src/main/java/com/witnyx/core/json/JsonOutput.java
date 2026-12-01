package com.witnyx.core.json;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.SerializableString;
import com.fasterxml.jackson.core.io.CharacterEscapes;
import com.fasterxml.jackson.core.json.JsonWriteFeature;
import com.fasterxml.jackson.databind.ObjectWriter;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

/**
 * Pretty-printed JSON for the documents Witnyx writes (Plan 3B ruling 7). Files get plain UTF-8. Standard
 * output gets ASCII only: an agent shows those bytes to a model or a person, and a bidi control in a component name
 * could reorder what they see. Any JSON parser reads the same value from both.
 */
public final class JsonOutput {

    private static final ObjectWriter UTF8 = JsonMapper.builder()
            .enable(SerializationFeature.INDENT_OUTPUT)
            .build()
            .writer();
    private static final ObjectWriter ASCII = JsonMapper.builder()
            .enable(SerializationFeature.INDENT_OUTPUT)
            .enable(JsonWriteFeature.ESCAPE_NON_ASCII)
            .build()
            .writer()
            .with(new AsciiEscapes());

    private JsonOutput() {
    }

    /**
     * {@code document} as pretty-printed JSON, ending with {@link System#lineSeparator()}.
     *
     * @param ascii true for ASCII only: every character outside printable ASCII, DEL included, is written as a
     *              six-character escape (a backslash, {@code u} and four hex digits), and a character outside the
     *              Basic Multilingual Plane as an escaped surrogate pair; false for plain UTF-8
     * @throws WitnyxException WX-INTERNAL when Jackson cannot write the document
     */
    public static String write(Object document, boolean ascii) {
        try {
            return (ascii ? ASCII : UTF8).writeValueAsString(document) + System.lineSeparator();
        } catch (JsonProcessingException e) {
            throw new WitnyxException(ErrorCode.INTERNAL,
                    "Could not write the JSON document: " + e.getOriginalMessage(), null, false, e);
        }
    }

    /**
     * JSON's standard escapes plus DEL (0x7F). ESCAPE_NON_ASCII escapes every character above 0x7F, but DEL is
     * ASCII, so Jackson would write it as it is.
     */
    private static final class AsciiEscapes extends CharacterEscapes {

        private final int[] escapes;

        AsciiEscapes() {
            escapes = CharacterEscapes.standardAsciiEscapesForJSON(); // a copy, safe to change
            escapes[0x7F] = CharacterEscapes.ESCAPE_STANDARD;
        }

        @Override
        public int[] getEscapeCodesForAscii() {
            return escapes;
        }

        @Override
        public SerializableString getEscapeSequence(int ch) {
            return null; // only ESCAPE_STANDARD is used, so Jackson never asks for a custom sequence
        }
    }
}
