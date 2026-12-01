package com.witnyx.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The shared helper of the docs tests (Plan D, Task 3): pages, front matter, headings, anchors and fences. */
class DocsSiteTest {

    @TempDir
    Path dir;

    private Path file(String name, String text) throws IOException {
        Path file = dir.resolve(name);
        Files.writeString(file, text, StandardCharsets.UTF_8);
        return file;
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "WX-SBOM-NOT-FOUND|wx-sbom-not-found",
            "WX-NET-OSV|wx-net-osv",
            "Exit code 0|exit-code-0",
            "failOn|failon",
            "What Witnyx found|what-witnyx-found",
            "All fields|all-fields",
            "How to fix it|how-to-fix-it",
            "securityTxtUrl|securitytxturl",
            "Text (the default)|text-the-default",
            "snake_case and `code`|snake_case-and-code"})
    void anchorIsTheSlugStarlightGivesAHeading(String heading, String anchor) {
        assertThat(DocsSite.anchor(heading)).isEqualTo(anchor);
    }

    @Test
    void theHomePageOfTheRealSiteIsFound() {
        assertThat(DocsSite.page("")).isEqualTo(DocsSite.CONTENT.resolve("index.mdx"));
        assertThat(DocsSite.pages()).contains(DocsSite.CONTENT.resolve("index.mdx"));
    }

    @Test
    void aSlugWithoutAPageIsAnError() {
        assertThatThrownBy(() -> DocsSite.page("no/such/page"))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("'no/such/page'");
    }

    @Test
    void readTurnsWindowsLineEndsIntoNewlines() throws IOException {
        assertThat(DocsSite.read(file("crlf.md", "one\r\ntwo\r\n"))).isEqualTo("one\ntwo\n");
    }

    @Test
    void titleIsTheFrontMatterTitleWithoutQuotes() throws IOException {
        assertThat(DocsSite.title(file("plain.md", "---\ntitle: Exit codes\n---\n\nText\n"))).isEqualTo("Exit codes");
        assertThat(DocsSite.title(file("double.md", "---\ndescription: x\ntitle: \"Errors: RL codes\"\n---\n")))
                .isEqualTo("Errors: RL codes");
        assertThat(DocsSite.title(file("single.md", "---\ntitle: 'Install'\n---\n"))).isEqualTo("Install");
    }

    @Test
    void aPageWithoutFrontMatterOrTitleIsAnError() throws IOException {
        Path none = file("none.md", "# Heading\n");
        Path open = file("open.md", "---\ntitle: Open\n");
        Path untitled = file("untitled.md", "---\ndescription: x\n---\n");

        assertThatThrownBy(() -> DocsSite.title(none)).isInstanceOf(AssertionError.class)
                .hasMessageContaining("has no front matter");
        assertThatThrownBy(() -> DocsSite.title(open)).isInstanceOf(AssertionError.class)
                .hasMessageContaining("has no end to its front matter");
        assertThatThrownBy(() -> DocsSite.title(untitled)).isInstanceOf(AssertionError.class)
                .hasMessageContaining("has no title");
    }

    @Test
    void headingsIgnoreHeadingsInsideFences() throws IOException {
        Path page = file("headings.md", """
                ---
                title: Headings
                ---

                # Not level two
                ## One
                ##Not a heading
                ```md
                ## Inside a fence
                ```
                ~~~~
                ## Inside a tilde fence
                ```
                ## Still inside
                ~~~~
                ## Two  \s
                ### Three
                """);

        assertThat(DocsSite.headings(page, 2)).containsExactly("One", "Two");
        assertThat(DocsSite.headings(page, 3)).containsExactly("Three");
        assertThat(DocsSite.headings(page, 1)).containsExactly("Not level two");
    }

    @Test
    void fencesReadTheLanguageAttributesFlagsAndLines() throws IOException {
        Path page = file("fences.md", """
                Intro

                ```console run exit="1" sbom="cyclonedx-1.6-minimal.json" osv=none excerpt
                $ witnyx check bom.json
                Release security check
                ```

                ```
                no info string
                ```
                """);

        List<DocsSite.Fence> fences = DocsSite.fences(page);

        assertThat(fences).hasSize(2);
        DocsSite.Fence run = fences.get(0);
        assertThat(run.file()).isEqualTo(page);
        assertThat(run.line()).isEqualTo(3);
        assertThat(run.language()).isEqualTo("console");
        assertThat(run.attributes()).containsExactlyInAnyOrderEntriesOf(
                Map.of("exit", "1", "sbom", "cyclonedx-1.6-minimal.json", "osv", "none"));
        assertThat(run.flags()).containsExactlyInAnyOrder("run", "excerpt");
        assertThat(run.lines()).containsExactly("$ witnyx check bom.json", "Release security check");
        DocsSite.Fence plain = fences.get(1);
        assertThat(plain.line()).isEqualTo(8);
        assertThat(plain.language()).isEmpty();
        assertThat(plain.attributes()).isEmpty();
        assertThat(plain.flags()).isEmpty();
        assertThat(plain.lines()).containsExactly("no info string");
    }

    @Test
    void aQuotedAttributeKeepsItsSpaces() throws IOException {
        Path page = file("quoted.md", "```json title=\"Text report\" run\n{}\n```\n");

        DocsSite.Fence fence = DocsSite.fences(page).getFirst();

        assertThat(fence.language()).isEqualTo("json");
        assertThat(fence.attributes()).containsOnly(Map.entry("title", "Text report"));
        assertThat(fence.flags()).containsExactly("run");
    }

    @Test
    void aLongerFenceHoldsAShorterOne() throws IOException {
        Path page = file("nested.md", """
                ````md
                ```console run exit="0"
                $ witnyx version
                ```
                ````
                """);

        List<DocsSite.Fence> fences = DocsSite.fences(page);

        assertThat(fences).singleElement().satisfies(fence -> {
            assertThat(fence.language()).isEqualTo("md");
            assertThat(fence.lines()).containsExactly("```console run exit=\"0\"", "$ witnyx version", "```");
        });
    }

    @Test
    void tildeFencesCountAndIndentedFencesToo() throws IOException {
        Path page = file("tilde.md", "~~~yaml\nversion: 1\n```\n~~~\n\n- item\n\n  ```text\n  indented\n  ```\n");

        List<DocsSite.Fence> fences = DocsSite.fences(page);

        assertThat(fences).hasSize(2);
        assertThat(fences.get(0).language()).isEqualTo("yaml");
        assertThat(fences.get(0).lines()).containsExactly("version: 1", "```");
        assertThat(fences.get(1).line()).isEqualTo(8);
        assertThat(fences.get(1).language()).isEqualTo("text");
        assertThat(fences.get(1).lines()).containsExactly("  indented");
    }

    @Test
    void anUnclosedFenceRunsToTheEndOfTheFile() throws IOException {
        Path page = file("unclosed.md", "Text\n```text\nlast line\n");

        // The empty string is what follows the file's final newline.
        assertThat(DocsSite.fences(page)).singleElement().satisfies(fence -> {
            assertThat(fence.line()).isEqualTo(2);
            assertThat(fence.lines()).containsExactly("last line", "");
        });
    }

    @Test
    void twoBackticksOrABacktickInTheInfoStringAreNoFence() throws IOException {
        Path page = file("inline.md", "``not a fence``\n```a`b\ntext\n");

        assertThat(DocsSite.fences(page)).isEmpty();
    }
}
