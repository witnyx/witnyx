package com.witnyx.core.report;

import org.junit.jupiter.api.Test;

import static com.witnyx.core.report.MarkdownText.code;
import static com.witnyx.core.testing.TestText.u;
import static org.assertj.core.api.Assertions.assertThat;

class MarkdownTextTest {

    @Test
    void wrapsTextInACodeSpan() {
        assertThat(code("log4j-core")).isEqualTo("`log4j-core`");
    }

    @Test
    void leavesPipesAloneOutsideATable() {
        assertThat(code("a|b")).isEqualTo("`a|b`");
    }

    @Test
    void escapesPipesInATableCellSoItStaysWhole() {
        // GitHub splits table cells on "|" even inside code spans (Plan 3B ruling 11).
        assertThat(MarkdownText.cell("1 (" + code("a|b") + ")")).isEqualTo("1 (`a\\|b`)");
        assertThat(MarkdownText.cell("0")).isEqualTo("0");
    }

    @Test
    void padsWhenTheTextStartsAndEndsWithASpace() {
        // CommonMark strips one space from each side of such a span, so one more goes on each side.
        assertThat(code(" a ")).isEqualTo("`  a  `");
        assertThat(code("  a b  ")).isEqualTo("`   a b   `");
        // No strip happens, so no padding: one side only, or nothing but spaces.
        assertThat(code(" a")).isEqualTo("` a`");
        assertThat(code("a ")).isEqualTo("`a `");
        assertThat(code("  ")).isEqualTo("`  `");
        // A backtick at one edge and a space at the other: one pad covers both rules.
        assertThat(code(" a`")).isEqualTo("``  a` ``");
    }

    @Test
    void usesAFenceLongerThanAnyBacktickRunInside() {
        assertThat(code("x`y")).isEqualTo("``x`y``");
        assertThat(code("a``b")).isEqualTo("```a``b```");
    }

    @Test
    void padsWhenTheTextStartsOrEndsWithABacktick() {
        assertThat(code("`lead")).isEqualTo("`` `lead ``");
        assertThat(code("trail`")).isEqualTo("`` trail` ``");
        assertThat(code("`")).isEqualTo("`` ` ``");
    }

    @Test
    void showsHtmlAndMentionsLiterally() {
        assertThat(code("<img src=x onerror=alert(1)>")).isEqualTo("`<img src=x onerror=alert(1)>`");
        assertThat(code("@octocat")).isEqualTo("`@octocat`");
    }

    @Test
    void escapesLineBreaksAndBidiControls() {
        assertThat(code("a\nb")).isEqualTo("`a" + u(0x0a) + "b`");
        assertThat(code("x" + (char) 0x202E + "y")).isEqualTo("`x" + u(0x202e) + "y`");
    }

    @Test
    void neutralisesACiLogCommand() {
        assertThat(code("::error::x")).isEqualTo("`" + u(0x3a) + ":error::x`");
    }

    @Test
    void showsAtMost1000CharactersAndSaysWhenItCut() {
        assertThat(MarkdownText.MAX_SPAN).isEqualTo(1000);
        assertThat(code("a".repeat(1000))).isEqualTo("`" + "a".repeat(1000) + "`");
        assertThat(code("a".repeat(1001))).isEqualTo("`" + "a".repeat(1000) + "` (shortened)");
        assertThat(code("a".repeat(100_000))).hasSize(1002 + " (shortened)".length());
    }

    @Test
    void cutsTheSafeTextAndAppliesTheFenceRulesToWhatIsLeft() {
        // An escaped line break counts as the six characters shown. Here it would cross the cut (995 + 6 > 1000), so it
        // is dropped whole, not left as a partial escape.
        assertThat(code("a".repeat(995) + "\n" + "b")).isEqualTo("`" + "a".repeat(995) + "` (shortened)");
        // One that ends exactly at the cut (994 + 6 = 1000) is kept whole.
        assertThat(code("a".repeat(994) + "\n" + "b")).isEqualTo("`" + "a".repeat(994) + "\\" + "u000a` (shortened)");
        // The cut leaves a backtick at the edge, so the fences get a space each.
        assertThat(code("a".repeat(999) + "`" + "b")).isEqualTo("`` " + "a".repeat(999) + "` `` (shortened)");
    }

    @Test
    void neverCutsASurrogatePairInTwo() {
        String face = Character.toString(0x1F600);

        // 998 + 2 = 1000 characters fit; 999 + 2 would end the cut between the pair's two halves.
        assertThat(code("a".repeat(998) + face)).isEqualTo("`" + "a".repeat(998) + face + "`");
        assertThat(code("a".repeat(999) + face)).isEqualTo("`" + "a".repeat(999) + "` (shortened)");
    }

    @Test
    void writesNothingForNullOrEmptyText() {
        assertThat(code(null)).isEmpty();
        assertThat(code("")).isEmpty();
    }
}
