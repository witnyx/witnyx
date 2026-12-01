package com.witnyx.cli;

import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.RegulatoryNote;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The findings pages (Plan D, Task 6). Every report links a finding to {@link DocsUrls#finding}, so each kind has its
 * page at that URL, with the four fixed headings, real output, the rule that fails the build, and its place in the
 * Findings sidebar under the CLI's label. The exploited page quotes the regulatory note as the code builds it.
 */
class DocsFindingsPagesTest {

    /** The fixed headings of every findings page, in this order; other topics are "###" sections under them. */
    static final List<String> HEADINGS = List.of("What Witnyx found", "Where the data comes from",
            "How to fix it", "When it fails the build");

    /**
     * Each kind's label, as the CLI writes it in the Markdown report's table; it is also the page's title. In the
     * order of the Findings sidebar, which follows the spec's site map (§5).
     */
    static final Map<FindingKind, String> LABELS = labels();

    private static final Path SIDEBAR = DocsSite.ROOT.resolve("src").resolve("sidebar").resolve("findings.mjs");
    /** An import of a generated example, as the header's "Generated files" shows it. */
    private static final Pattern GENERATED_EXAMPLE =
            Pattern.compile("(?m)^import \\w+ from '(?:\\.\\./)+generated/examples/[^']+\\?raw';$");
    /** A code span that starts with the option, such as `--fail-on` or `--fail-on eol`. */
    private static final String FAIL_ON = "`--fail-on";

    private static Map<FindingKind, String> labels() {
        Map<FindingKind, String> labels = new LinkedHashMap<>();
        labels.put(FindingKind.EXPLOITED, "Actively exploited");
        labels.put(FindingKind.VULNERABILITY, "Other known vulnerabilities");
        labels.put(FindingKind.EOL, "End of life");
        labels.put(FindingKind.QUALITY, "SBOM quality");
        labels.put(FindingKind.DISCLOSURE, "Disclosure");
        return labels;
    }

    /** The page's slug: the path of the URL that reports print for the kind, such as "findings/eol". */
    static String slug(FindingKind kind) {
        return DocsUrls.finding(kind).substring(DocsUrls.BASE.length() + 1);
    }

    private static Path page(FindingKind kind) {
        return DocsSite.page(slug(kind));
    }

    /** The page's lines outside fenced blocks, with their 1-based line numbers, in order. */
    private static Map<Integer, String> linesOutsideFences(Path page) {
        Set<Integer> fenced = new HashSet<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (int line = fence.line(); line <= fence.line() + fence.lines().size() + 1; line++) {
                fenced.add(line);
            }
        }
        String[] lines = DocsSite.read(page).split("\n", -1);
        Map<Integer, String> outside = new LinkedHashMap<>();
        for (int i = 0; i < lines.length; i++) {
            if (!fenced.contains(i + 1)) {
                outside.put(i + 1, lines[i]);
            }
        }
        return outside;
    }

    /**
     * Each Starlight aside of this type outside fenced blocks (":::danger" or ":::danger[Title]" up to ":::"), as its
     * non-blank lines, stripped.
     */
    static List<List<String>> asides(Path page, String type) {
        List<List<String>> asides = new ArrayList<>();
        List<String> body = null;
        for (String line : linesOutsideFences(page).values()) {
            String text = line.strip();
            if (body == null) {
                if (text.equals(":::" + type) || text.startsWith(":::" + type + "[")) {
                    body = new ArrayList<>();
                }
            } else if (text.equals(":::")) {
                asides.add(List.copyOf(body));
                body = null;
            } else if (!text.isEmpty()) {
                body.add(text);
            }
        }
        return asides;
    }

    /** The text under a "## " heading, up to the next "## " heading, outside fenced blocks. */
    static String section(Path page, String heading) {
        StringBuilder text = new StringBuilder();
        boolean inside = false;
        for (String line : linesOutsideFences(page).values()) {
            if (line.startsWith("## ")) {
                inside = line.substring(3).strip().equals(heading);
            } else if (inside) {
                text.append(line).append('\n');
            }
        }
        return text.toString();
    }

    @Test
    void everyKindHasALabel() {
        assertThat(LABELS.keySet()).containsExactlyInAnyOrder(FindingKind.values());
    }

    @ParameterizedTest
    @EnumSource(FindingKind.class)
    void eachKindHasItsPageAtTheUrlReportsPrint(FindingKind kind) {
        assertThat(DocsSite.title(page(kind))).isEqualTo(LABELS.get(kind));
    }

    @ParameterizedTest
    @EnumSource(FindingKind.class)
    void eachPageHasTheFixedHeadingsInOrder(FindingKind kind) {
        assertThat(DocsSite.headings(page(kind), 2)).isEqualTo(HEADINGS);
    }

    @ParameterizedTest
    @EnumSource(FindingKind.class)
    void eachPageShowsRealOutput(FindingKind kind) {
        Path page = page(kind);
        boolean runnable = DocsSite.fences(page).stream().anyMatch(DocsExampleRunner::isExample);
        boolean imported = GENERATED_EXAMPLE.matcher(DocsSite.read(page)).find();

        assertThat(runnable || imported)
                .withFailMessage("%s has no runnable example and imports no generated example", page)
                .isTrue();
    }

    @ParameterizedTest
    @EnumSource(FindingKind.class)
    void eachPageSaysWhenTheFindingFailsTheBuild(FindingKind kind) {
        assertThat(section(page(kind), "When it fails the build")).contains(FAIL_ON);
    }

    @Test
    void theExploitedPageQuotesTheRegulatoryNoteInADangerAside() {
        List<List<String>> asides = asides(page(FindingKind.EXPLOITED), "danger");

        assertThat(asides).hasSize(1);
        assertThat(String.join(" ", asides.getFirst())).isEqualTo(RegulatoryNote.standard().text());
    }

    @ParameterizedTest
    @EnumSource(value = FindingKind.class, names = "EXPLOITED", mode = EnumSource.Mode.EXCLUDE)
    void noOtherFindingsPageHasADangerAside(FindingKind kind) {
        assertThat(asides(page(kind), "danger")).isEmpty();
    }

    @Test
    void theSidebarListsEveryFindingsPageUnderItsLabel() {
        List<String> expected = LABELS.entrySet().stream()
                .map(e -> "{ label: '" + e.getValue() + "', slug: '" + slug(e.getKey()) + "' },")
                .toList();
        List<String> items = DocsSite.read(SIDEBAR).lines()
                .map(String::strip)
                .filter(line -> line.startsWith("{ label:"))
                .toList();

        assertThat(items).containsExactlyElementsOf(expected);
    }

    @Test
    void asidesAndSectionsAreReadOutsideFencedBlocks(@TempDir Path dir) throws IOException {
        Path page = dir.resolve("page.md");
        Files.writeString(page, """
                ---
                title: Sample
                ---

                ## One

                ```md
                :::danger
                Not an aside.
                :::
                ## Not a heading
                ```

                :::danger[A title]
                First line,

                second line.
                :::

                ## Two

                Text of two.
                """, StandardCharsets.UTF_8);

        assertThat(asides(page, "danger")).containsExactly(List.of("First line,", "second line."));
        assertThat(asides(page, "note")).isEmpty();
        assertThat(section(page, "One")).doesNotContain("Not a heading").contains("First line,");
        assertThat(section(page, "Two").strip()).isEqualTo("Text of two.");
    }
}
