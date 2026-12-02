package com.witnyx.core.report;

import org.junit.jupiter.api.Test;

import static com.witnyx.core.testing.TestText.u;
import static org.assertj.core.api.Assertions.assertThat;

class HtmlTextTest {

    @Test
    void escapesTheFiveCharactersHtmlGivesAMeaning() {
        assertThat(HtmlText.text("<script>alert(\"x\" & 'y')</script>"))
                .isEqualTo("&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;");
    }

    @Test
    void showsControlAndBidiCharactersAsVisibleEscapes() {
        assertThat(HtmlText.text("a" + (char) 0x1b + "[2K" + (char) 0x202e + "<b"))
                .isEqualTo("a" + u(0x1b) + "[2K" + u(0x202e) + "&lt;b");
    }

    @Test
    void nullAndEmptyGiveNothing() {
        assertThat(HtmlText.text(null)).isEmpty();
        assertThat(HtmlText.text("")).isEmpty();
        assertThat(HtmlText.escape(null)).isEmpty();
    }

    @Test
    void cutsLongOutsideTextLikeTheMarkdownWriterAndSaysSo() {
        String text = HtmlText.text("<".repeat(MarkdownText.MAX_SPAN + 50));

        assertThat(text).isEqualTo("&lt;".repeat(MarkdownText.MAX_SPAN) + MarkdownText.SHORTENED);
    }

    @Test
    void theCutNeverSplitsAnEscape() {
        String outside = "a".repeat(MarkdownText.MAX_SPAN - 3) + (char) 0x1b + "tail";

        assertThat(HtmlText.text(outside)).isEqualTo("a".repeat(MarkdownText.MAX_SPAN - 3) + MarkdownText.SHORTENED);
    }

    @Test
    void escapeLeavesOtherTextAsItIsButNeverCutsIt() {
        assertThat(HtmlText.escape("Spring Framework 6.0 → 7.0 · ok")).isEqualTo("Spring Framework 6.0 → 7.0 · ok");
        assertThat(HtmlText.escape("x".repeat(MarkdownText.MAX_SPAN + 1))).hasSize(MarkdownText.MAX_SPAN + 1);
    }

    @Test
    void anOsvLinkOnlyForAnIdMadeOfSafeCharacters() {
        assertThat(HtmlText.osvUrl("GHSA-jfh8-c2jp-5v3q")).isEqualTo("https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q");
        assertThat(HtmlText.osvUrl("MAL-2025-1234")).isEqualTo("https://osv.dev/vulnerability/MAL-2025-1234");
        assertThat(HtmlText.osvUrl("PYSEC-2021.19_x:y")).isEqualTo("https://osv.dev/vulnerability/PYSEC-2021.19_x:y");
        assertThat(HtmlText.osvUrl("x\"><script>")).isNull();
        assertThat(HtmlText.osvUrl("../../evil")).isNull();
        assertThat(HtmlText.osvUrl("a/b")).isNull();
        assertThat(HtmlText.osvUrl("")).isNull();
        assertThat(HtmlText.osvUrl(null)).isNull();
        assertThat(HtmlText.osvUrl("A".repeat(101))).isNull();
    }

    @Test
    void aDocsLinkOnlyToOurOwnDocsSite() {
        assertThat(HtmlText.docsUrl("https://docs.witnyx.dev/findings/exploited")).isEqualTo("https://docs.witnyx.dev/findings/exploited");
        assertThat(HtmlText.docsUrl("https://docs.witnyx.dev.evil.example/x")).isNull();
        assertThat(HtmlText.docsUrl("javascript:alert(1)")).isNull();
        assertThat(HtmlText.docsUrl("https://docs.witnyx.dev/a\"b")).isNull();
        assertThat(HtmlText.docsUrl(null)).isNull();
    }
}
