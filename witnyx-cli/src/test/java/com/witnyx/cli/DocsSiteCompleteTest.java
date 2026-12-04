package com.witnyx.cli;

import static org.assertj.core.api.Assertions.assertThat;

import com.witnyx.core.report.Schemas;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The site as a whole (Plan D, Task 11): exactly the pages of the plan's page table, each with a title, each but the
 * home page once in the sidebar, and a floor on the examples the test suite runs.
 */
class DocsSiteCompleteTest {

    /** Every page of the plan's "Pages, URLs and anchors" table, by slug; "" is the home page. */
    static final List<String> SLUGS = List.of(
            "",
            "install", "first-check", "ci/github-actions", "ci/gitlab", "ci/jenkins", "ci/docker", "build-from-source",
            "guides/configure", "guides/fail-on", "guides/not-affected", "guides/vex", "guides/compare-releases",
            "guides/offline", "guides/agents", "guides/mcp",
            "findings/exploited", "findings/vulnerability", "findings/eol", "findings/quality", "findings/disclosure",
            "reference/commands", "reference/commands/check", "reference/commands/init",
            "reference/commands/cache-update", "reference/commands/vex-export", "reference/commands/vex-import",
            "reference/commands/schema", "reference/commands/version",
            "reference/commands/mcp", "reference/commands/upload", "reference/commands/diff",
            "config", "reference/exit-codes", "reference/errors", "reference/report-formats",
            "reference/schemas/report", "reference/schemas/error", "reference/schemas/config",
            "reference/schemas/init", "reference/schemas/help", "reference/schemas/upload", "reference/schemas/diff",
            "reference/schemas/vex",
            "concepts/how-it-works", "concepts/eu-cyber-resilience-act", "concepts/privacy",
            "cloud");

    /** The runnable examples on the site when Plan D was written; fewer means examples were dropped. */
    static final int MIN_RUNNABLE_EXAMPLES = 62;

    private static final Pattern SIDEBAR_SLUG = Pattern.compile("slug:\\s*'([^']*)'");

    @Test
    void theSiteHasExactlyThePagesOfThePlan() {
        List<String> slugs = DocsSite.pages().stream().map(DocsSiteCompleteTest::slugOf).toList();
        assertThat(slugs).doesNotHaveDuplicates().containsExactlyInAnyOrderElementsOf(SLUGS);
    }

    @Test
    void everyPageHasATitle() {
        for (Path page : DocsSite.pages()) {
            assertThat(DocsSite.title(page)).as(page.toString()).isNotBlank();
        }
    }

    @Test
    void theSidebarListsEveryPageButTheHomePageOnce() throws IOException {
        List<String> listed = new ArrayList<>();
        try (Stream<Path> modules = Files.list(DocsSite.ROOT.resolve("src").resolve("sidebar"))) {
            for (Path module : modules.filter(p -> p.toString().endsWith(".mjs")).sorted().toList()) {
                Matcher slug = SIDEBAR_SLUG.matcher(DocsSite.read(module));
                while (slug.find()) {
                    listed.add(slug.group(1));
                }
            }
        }
        assertThat(listed).doesNotHaveDuplicates()
                .containsExactlyInAnyOrderElementsOf(SLUGS.stream().filter(s -> !s.isEmpty()).toList());
    }

    /** The site serves every schema the CLI bundles at its $id, so the list in shared.mjs follows Schemas.NAMES. */
    @Test
    void theSiteServesEverySchemaTheCliBundles() {
        Matcher kinds = Pattern.compile("SCHEMA_KINDS = \\[([^\\]]*)]")
                .matcher(DocsSite.read(DocsSite.ROOT.resolve("scripts").resolve("shared.mjs")));

        assertThat(kinds.find()).as("SCHEMA_KINDS in docs/site/scripts/shared.mjs").isTrue();
        assertThat(Pattern.compile("'([^']+)'").matcher(kinds.group(1)).results().map(m -> m.group(1)))
                .containsExactlyElementsOf(Schemas.NAMES);
    }

    @Test
    void theSiteKeepsItsRunnableExamples() {
        long runnable = DocsSite.pages().stream()
                .flatMap(page -> DocsSite.fences(page).stream())
                .filter(fence -> fence.flags().contains("run"))
                .count();
        assertThat(runnable).isGreaterThanOrEqualTo(MIN_RUNNABLE_EXAMPLES);
    }

    @Test
    void aSlugIsThePathWithoutItsExtensionOrIndex() {
        assertThat(slugOf(DocsSite.CONTENT.resolve("index.mdx"))).isEmpty();
        assertThat(slugOf(DocsSite.CONTENT.resolve("cloud").resolve("index.md"))).isEqualTo("cloud");
        assertThat(slugOf(DocsSite.CONTENT.resolve("reference").resolve("commands").resolve("index.mdx")))
                .isEqualTo("reference/commands");
        assertThat(slugOf(DocsSite.CONTENT.resolve("findings").resolve("eol.md"))).isEqualTo("findings/eol");
    }

    /** The URL path of a page: "reference/commands/index.mdx" is "reference/commands", "index.mdx" is "". */
    static String slugOf(Path page) {
        String path = DocsSite.CONTENT.relativize(page).toString().replace('\\', '/').replaceFirst("\\.mdx?$", "");
        if (path.equals("index")) {
            return "";
        }
        return path.endsWith("/index") ? path.substring(0, path.length() - "/index".length()) : path;
    }
}
