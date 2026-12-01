package com.witnyx.core.testing;

import com.witnyx.core.report.TerminalText;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TestTextTest {

    @Test
    void buildsTheEscapeTerminalTextWrites() {
        for (int codePoint : new int[] {0x07, 0x0a, 0x1b, 0x9b, 0xa0, 0x202e}) {
            assertThat(TestText.u(codePoint)).hasSize(6)
                    .isEqualTo(TerminalText.safe(String.valueOf((char) codePoint)));
        }
    }
}
