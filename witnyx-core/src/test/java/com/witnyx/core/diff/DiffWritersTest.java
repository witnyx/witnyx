package com.witnyx.core.diff;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.TextStyle;
import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.witnyx.core.diff.DiffFixtures.cdx;
import static com.witnyx.core.diff.DiffFixtures.component;
import static com.witnyx.core.diff.DiffFixtures.sbomFile;
import static org.assertj.core.api.Assertions.assertThat;

class DiffWritersTest {

    private static final String SCHEMA = "/com/witnyx/core/schemas/diff-v1.json";
    private static final String VERSION = "0.3.0-test";

    @Test
    void theFullDiffAsText() {
        Golden.assertMatches(new DiffTextWriter().write(DiffFixtures.fullDiff()), "golden/diff/full.txt");
    }

    @Test
    void theFullDiffAsMarkdown() {
        Golden.assertMatches(new DiffMarkdownWriter().write(DiffFixtures.fullDiff()), "golden/diff/full.md");
    }

    @Test
    void theFullDiffAsJsonMatchesItsSchema() {
        String json = new DiffJsonWriter().write(DiffFixtures.fullDiff(), VERSION);

        SchemaAssert.assertValid(SCHEMA, json);
        Golden.assertMatches(json, "golden/diff/full.json");
    }

    @Test
    void twoReportsWithNotesAsText() {
        Golden.assertMatches(new DiffTextWriter().write(DiffFixtures.reportsOnlyDiff()),
                "golden/diff/reports-only.txt");
    }

    @Test
    void twoReportsWithNotesAsMarkdown() {
        Golden.assertMatches(new DiffMarkdownWriter().write(DiffFixtures.reportsOnlyDiff()),
                "golden/diff/reports-only.md");
    }

    @Test
    void anUnchangedDiffAsText() {
        Golden.assertMatches(new DiffTextWriter().write(DiffFixtures.unchangedDiff()), "golden/diff/unchanged.txt");
    }

    @Test
    void anUnchangedDiffAsMarkdown() {
        Golden.assertMatches(new DiffMarkdownWriter().write(DiffFixtures.unchangedDiff()),
                "golden/diff/unchanged.md");
    }

    @Test
    void everyDiffMatchesTheSchema() throws Exception {
        for (Diff diff : List.of(DiffFixtures.fullDiff(), DiffFixtures.reportsOnlyDiff(), DiffFixtures.unchangedDiff(),
                DiffFixtures.hostileDiff())) {
            SchemaAssert.assertValid(SCHEMA, new DiffJsonWriter().write(diff, VERSION));
        }
        String unchanged = new DiffJsonWriter().write(DiffFixtures.unchangedDiff(), VERSION);
        assertThat(new ObjectMapper().readTree(unchanged).path("changed").asBoolean(true)).isFalse();
    }

    @Test
    void outsideTextCannotBreakOutOfTheTerminal() {
        String text = new DiffTextWriter().write(DiffFixtures.hostileDiff());

        assertThat(text).doesNotContain(Character.toString(0x1B));
        Golden.assertMatches(text, "golden/diff/hostile.txt");
    }

    @Test
    void outsideTextCannotBreakOutOfTheMarkdown() {
        String markdown = new DiffMarkdownWriter().write(DiffFixtures.hostileDiff());

        assertThat(markdown).doesNotContain(Character.toString(0x1B));
        for (String row : markdown.lines().filter(l -> l.startsWith("| ")).toList()) {
            assertThat(row.replace("\\|", "").chars().filter(c -> c == '|').count()).as(row).isEqualTo(4);
        }
        Golden.assertMatches(markdown, "golden/diff/hostile.md");
    }

    @Test
    void jsonForStandardOutputIsAsciiOnly() throws Exception {
        String json = DiffJsonWriter.ascii().write(DiffFixtures.hostileDiff(), VERSION);

        assertThat(json.chars().allMatch(c -> c >= 0x20 && c < 0x7F || c == '\n' || c == '\r')).isTrue();
        JsonNode root = new ObjectMapper().readTree(json);
        assertThat(root.path("new").path("sbom").path("path").asText()).contains(Character.toString(0x1B));
    }

    @Test
    void theAsciiStyleReplacesTheArrows() {
        String text = new DiffTextWriter(new TextStyle(true, false)).write(DiffFixtures.fullDiff());

        assertThat(text).contains("4.17.20 -> 4.17.21").doesNotContain("→").doesNotContain("—")
                .doesNotContain("·");
    }

    @Test
    void aLongTableIsCutInMarkdownButNotInJsonOrText() throws Exception {
        List<String> components = new ArrayList<>();
        for (int i = 0; i < DiffMarkdownWriter.MAX_ROWS + 10; i++) {
            components.add(component("p" + i, "1", "pkg:npm/p" + i + "@1"));
        }
        Diff diff = Diff.compare(new DiffSide(sbomFile("a.json", cdx("1", component("x", "1", "pkg:npm/x@1"))), null),
                new DiffSide(sbomFile("b.json", cdx("2", components.toArray(String[]::new))), null));

        String markdown = new DiffMarkdownWriter().write(diff);
        String text = new DiffTextWriter().write(diff);
        JsonNode json = new ObjectMapper().readTree(new DiffJsonWriter().write(diff, VERSION));

        assertThat(markdown).contains("**Added (60)**", "… and 10 more. The JSON output lists them all.");
        assertThat(markdown.lines().filter(l -> l.startsWith("| `pkg:npm/p")).count()).isEqualTo(50);
        assertThat(text.lines().filter(l -> l.startsWith("    pkg:npm/p")).count()).isEqualTo(60);
        assertThat(json.path("components").path("added").size()).isEqualTo(60);
    }
}
