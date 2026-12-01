package com.witnyx.core.report;

import org.junit.jupiter.api.Test;

import static com.witnyx.core.testing.TestText.u;
import static org.assertj.core.api.Assertions.assertThat;

class TerminalTextTest {

    @Test
    void leavesOrdinaryTextAlone() {
        assertThat(TerminalText.safe("org.apache.logging.log4j:log4j-core")).isEqualTo("org.apache.logging.log4j:log4j-core");
        assertThat(TerminalText.safe("Grüße 1.0 → std::vector")).isEqualTo("Grüße 1.0 → std::vector");
    }

    @Test
    void keepsNullAsNull() {
        assertThat(TerminalText.safe(null)).isNull();
    }

    @Test
    void showsControlCharactersAsVisibleEscapes() {
        assertThat(TerminalText.safe("a\u001b[31mb\r\nc\td\u007fe\u009bf"))
                .isEqualTo("a\\u001b[31mb\\u000d\\u000ac\\u0009d\\u007fe\\u009bf");
    }

    @Test
    void showsBidiControlsAndLineSeparatorsAsVisibleEscapes() {
        assertThat(TerminalText.safe("\u202eabc\u2066x\u200f\u2028y\u2029"))
                .isEqualTo("\\u202eabc\\u2066x\\u200f\\u2028y\\u2029");
    }

    @Test
    void neutralisesAGitHubWorkflowCommandAtTheStart() {
        assertThat(TerminalText.safe("::error::forged")).isEqualTo("\\u003a:error::forged");
        assertThat(TerminalText.safe("  ::add-mask::x")).isEqualTo("  \\u003a:add-mask::x");
    }

    @Test
    void showsNonAsciiAndZeroWidthWhitespaceAsVisibleEscapes() {
        // GitHub's runner trims all Unicode whitespace before looking for "::", so none may hide in front of it.
        assertThat(TerminalText.safe("\u00a0::error::forged")).isEqualTo("\\u00a0::error::forged");
        assertThat(TerminalText.safe("\u2003\u3000\u202f\u1680::x")).isEqualTo("\\u2003\\u3000\\u202f\\u1680::x");
        assertThat(TerminalText.safe("\u200b\ufeff\u180e\u2060::x")).isEqualTo("\\u200b\\ufeff\\u180e\\u2060::x");
        assertThat(TerminalText.safe("my app 1.0")).isEqualTo("my app 1.0");
    }

    @Test
    void neutralisesAzurePipelinesLoggingCommandsAnywhere() {
        assertThat(TerminalText.safe("2.0 ##vso[task.setvariable variable=a]b"))
                .isEqualTo("2.0 \\u0023#vso[task.setvariable variable=a]b");
        assertThat(TerminalText.safe("##VSO[task.complete]")).isEqualTo("\\u0023#VSO[task.complete]");
    }

    @Test
    void showsEveryFormatCharacterAsAnEscape() {
        // Plan 3B ruling 8: by category, so the soft hyphen, the zero-width joiner and non-joiner and the
        // invisible operators U+2061 to U+2064 are escaped too.
        String text = "a" + (char) 0xAD + "b" + (char) 0x200D + "c" + (char) 0x200C + "d" + (char) 0x2061 + "e"
                + (char) 0x2064 + "f";

        assertThat(TerminalText.safe(text)).isEqualTo("a" + u(0xad) + "b" + u(0x200d) + "c" + u(0x200c) + "d"
                + u(0x2061) + "e" + u(0x2064) + "f");
    }

    @Test
    void showsATagCharacterAsItsTwoEscapedUtf16Units() {
        // U+E0041, TAG LATIN CAPITAL LETTER A, is Cf and outside the Basic Multilingual Plane.
        assertThat(TerminalText.safe("x" + Character.toString(0xE0041) + "y"))
                .isEqualTo("x" + u(0xdb40) + u(0xdc41) + "y");
        // U+E0000 is unassigned, but the tag block is escaped whole.
        assertThat(TerminalText.safe(Character.toString(0xE0000))).isEqualTo(u(0xdb40) + u(0xdc00));
    }

    @Test
    void showsAnUnpairedSurrogateAsAnEscape() {
        assertThat(TerminalText.safe("a" + (char) 0xD800 + "b" + (char) 0xDC00))
                .isEqualTo("a" + u(0xd800) + "b" + u(0xdc00));
    }

    @Test
    void keepsVisibleCharactersOutsideTheBasicPlane() {
        String rocket = Character.toString(0x1F680);
        assertThat(TerminalText.safe("ship " + rocket + " 1.0")).isEqualTo("ship " + rocket + " 1.0");
        // Ruling 8's cost: an emoji sequence shows its zero-width joiner as an escape.
        String man = Character.toString(0x1F468);
        String woman = Character.toString(0x1F469);
        assertThat(TerminalText.safe(man + (char) 0x200D + woman)).isEqualTo(man + u(0x200d) + woman);
    }
}
