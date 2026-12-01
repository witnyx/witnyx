package com.witnyx.core.json;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JsonOutputTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String BIDI_OVERRIDE = String.valueOf((char) 0x202E);
    private static final String TAG_A = Character.toString(0xE0041); // outside the Basic Multilingual Plane
    private static final String DEL = String.valueOf((char) 0x7F);

    /** Outside text as an agent could meet it: a bidi control, a tag character, DEL, and ordinary non-ASCII. */
    private static Map<String, Object> document() {
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("name", "a" + BIDI_OVERRIDE + "b" + TAG_A + "c" + DEL + "d" + (char) 0xE9
                + Character.toString(0x1F680) + "\t\n" + (char) 0x01 + "\"\\");
        document.put("list", List.of("plain", DEL));
        document.put("key" + BIDI_OVERRIDE, 1); // names are escaped too
        return document;
    }

    @Test
    void asciiOutputHasNoByteOutsidePrintableAsciiButLineBreaks() {
        byte[] bytes = JsonOutput.write(document(), true).getBytes(StandardCharsets.UTF_8);

        for (byte b : bytes) {
            assertThat(b == '\n' || b == '\r' || (b >= 0x20 && b <= 0x7E)).as("byte 0x%02X", b & 0xFF).isTrue();
        }
    }

    @Test
    void asciiOutputEscapesTheBidiControlTheTagCharacterAndDel() {
        String json = JsonOutput.write(document(), true);

        // Jackson writes upper-case hex; a character outside the BMP is an escaped surrogate pair.
        assertThat(json).contains("\\" + "u202E", "\\" + "uDB40" + "\\" + "uDC41", "\\" + "u007F", "\\" + "u00E9",
                "\\" + "uD83D" + "\\" + "uDE80", "\"key" + "\\" + "u202E\" : 1");
    }

    @Test
    void asciiOutputParsesBackToTheSameValue() throws Exception {
        assertThat(MAPPER.readValue(JsonOutput.write(document(), true), Map.class)).isEqualTo(document());
        assertThat(MAPPER.readTree(JsonOutput.write(document(), true)))
                .isEqualTo(MAPPER.readTree(JsonOutput.write(document(), false)));
    }

    @Test
    void utf8OutputKeepsTheCharacters() {
        String json = JsonOutput.write(document(), false);

        assertThat(json).contains(BIDI_OVERRIDE, TAG_A, DEL, String.valueOf((char) 0xE9));
    }

    @Test
    void bothArePrettyPrintedAndEndWithTheLineSeparator() {
        for (boolean ascii : new boolean[] {true, false}) {
            assertThat(JsonOutput.write(Map.of("a", 1), ascii)).isEqualTo(
                    "{" + System.lineSeparator() + "  \"a\" : 1" + System.lineSeparator() + "}"
                            + System.lineSeparator());
        }
    }

    @Test
    void aDocumentJacksonCannotWriteIsAnInternalError() {
        assertThatThrownBy(() -> JsonOutput.write(new Object(), true))
                .isInstanceOfSatisfying(WitnyxException.class,
                        e -> assertThat(e.code()).isEqualTo(ErrorCode.INTERNAL));
    }
}
