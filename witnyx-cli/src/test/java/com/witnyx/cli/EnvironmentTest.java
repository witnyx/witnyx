package com.witnyx.cli;

import com.witnyx.core.report.TextStyle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class EnvironmentTest {

    private static final TextStyle UNICODE_IN_COLOUR = new TextStyle(false, true);
    private static final TextStyle ASCII = new TextStyle(true, false);

    @Test
    void anInteractiveUtf8TerminalGetsColourAndUnicode() {
        assertThat(new Environment(Map.of(), true, "UTF-8").textStyle(false)).isEqualTo(UNICODE_IN_COLOUR);
    }

    @Test
    void aPipeOrFileGetsUnicodeWithoutColour() {
        assertThat(new Environment(Map.of(), false, "UTF-8").textStyle(false)).isEqualTo(TextStyle.PLAIN);
    }

    @Test
    void theNoColorFlagGivesAscii() {
        assertThat(new Environment(Map.of(), true, "UTF-8").textStyle(true)).isEqualTo(ASCII);
        assertThat(new Environment(Map.of(), false, "UTF-8").textStyle(true)).isEqualTo(ASCII);
    }

    @Test
    void aNonEmptyNoColorVariableGivesAscii() {
        assertThat(new Environment(Map.of("NO_COLOR", "1"), true, "UTF-8").textStyle(false)).isEqualTo(ASCII);
    }

    @Test
    void anEmptyNoColorVariableIsIgnored() {
        // no-color.org: the variable counts only when it is set to a non-empty value.
        assertThat(new Environment(Map.of("NO_COLOR", ""), true, "UTF-8").textStyle(false))
                .isEqualTo(UNICODE_IN_COLOUR);
    }

    @ParameterizedTest
    @ValueSource(strings = {"US-ASCII", "windows-1252", "ISO-8859-1", "no-such-charset", ""})
    void anEncodingOtherThanUtf8GivesAscii(String encoding) {
        assertThat(new Environment(Map.of(), true, encoding).textStyle(false)).isEqualTo(ASCII);
    }

    @ParameterizedTest
    @ValueSource(strings = {"UTF-8", "utf-8", "UTF8", "utf8"})
    void recognisesUtf8UnderItsNames(String encoding) {
        assertThat(new Environment(Map.of(), false, encoding).textStyle(false)).isEqualTo(TextStyle.PLAIN);
    }

    @Test
    void theSystemEnvironmentGivesAStyleWhateverThisTerminalIs() {
        // Environment.system() reads this process, which differs between machines; --no-color always wins.
        assertThat(Environment.system().textStyle(true)).isEqualTo(ASCII);
    }

    @Test
    void theThreeArgumentEnvironmentHasAnEmptyStandardInput() throws IOException {
        assertThat(new Environment(Map.of(), false, "UTF-8").stdin().readAllBytes()).isEmpty();
        assertThat(new Environment(Map.of(), false, "UTF-8", null).stdin().readAllBytes()).isEmpty();
    }

    @Test
    void theSystemEnvironmentReadsThisProcessStandardInput() {
        assertThat(Environment.system().stdin()).isSameAs(System.in);
    }

    @Test
    void theCallerComesFromTheAgentFlagAndTheVariables() {
        Environment claudeCode = new Environment(Map.of("CLAUDECODE", "1"), false, "UTF-8");
        Environment plain = new Environment(Map.of(), false, "UTF-8");

        assertThat(claudeCode.caller(null).isAgent()).isTrue();
        assertThat(claudeCode.caller(false).isAgent()).isFalse();
        assertThat(plain.caller(true).isAgent()).isTrue();
        assertThat(plain.caller(null).type()).isEqualTo("human");
    }
}
