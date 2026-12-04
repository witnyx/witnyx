package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.upload.UploadClient;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The reference pages (Plan D, Task 5): each exists with its title and is in the sidebar; the fixed anchors exist;
 * command pages leave the fragment's headings to the fragment (ruling 13); every YAML block of the config page loads;
 * the pages show runnable examples; the upload page says what the service is and what it is sent.
 */
class DocsReferencePagesTest {

    /** Task 5's pages and their titles, in sidebar order. */
    static final Map<String, String> PAGES = new LinkedHashMap<>();

    /** The command pages, by the name of their file, and the command each one documents. */
    static final Map<String, String> COMMANDS = new LinkedHashMap<>();

    /** The schema pages, by schema name, and their titles. */
    static final Map<String, String> SCHEMAS = new LinkedHashMap<>();

    /** The headings the generated command fragments own; a page that imports one never adds them (ruling 13). */
    static final List<String> FRAGMENT_HEADINGS = List.of("Usage", "Arguments", "Options", "Subcommands", "Exit codes");

    /** The commands whose pages show a runnable example; mcp and upload cannot run (Plan D, "Runnable examples"). */
    static final List<String> RUNNABLE = List.of("check", "init", "cache-update", "schema", "version");

    /** At least this many runnable examples on the reference pages; DocsExamplesTest runs them. */
    static final int MIN_RUNNABLE_EXAMPLES = 23;

    private static final Path SIDEBAR = DocsSite.ROOT.resolve("src").resolve("sidebar").resolve("reference.mjs");

    static {
        COMMANDS.put("check", "witnyx check");
        COMMANDS.put("init", "witnyx init");
        COMMANDS.put("cache-update", "witnyx cache update");
        COMMANDS.put("vex-export", "witnyx vex export");
        COMMANDS.put("vex-import", "witnyx vex import");
        COMMANDS.put("schema", "witnyx schema");
        COMMANDS.put("version", "witnyx version");
        COMMANDS.put("mcp", "witnyx mcp");
        COMMANDS.put("upload", "witnyx upload");

        SCHEMAS.put("report", "Report schema");
        SCHEMAS.put("error", "Error document schema");
        SCHEMAS.put("config", "Configuration file schema");
        SCHEMAS.put("init", "Init plan schema");
        SCHEMAS.put("help", "Command reference schema");
        SCHEMAS.put("upload", "Upload document schema");
        SCHEMAS.put("vex", "VEX summary schema");

        PAGES.put("reference/commands", "Commands");
        COMMANDS.forEach((name, command) -> PAGES.put("reference/commands/" + name, command));
        PAGES.put("config", "Configuration file");
        PAGES.put("reference/exit-codes", "Exit codes");
        PAGES.put("reference/errors", "Error codes");
        PAGES.put("reference/report-formats", "Report formats");
        SCHEMAS.forEach((name, title) -> PAGES.put("reference/schemas/" + name, title));
    }

    /** The anchors of the page's level-2 headings, in order. */
    private static List<String> anchors(Path page) {
        return DocsSite.headings(page, 2).stream().map(DocsSite::anchor).toList();
    }

    /** The runnable examples of the page. */
    private static List<DocsSite.Fence> examples(Path page) {
        return DocsSite.fences(page).stream().filter(DocsExampleRunner::isExample).toList();
    }

    @Test
    void everyReferencePageExistsWithItsTitle() {
        Map<String, String> titles = new LinkedHashMap<>();
        PAGES.keySet().forEach(slug -> titles.put(slug, DocsSite.title(DocsSite.page(slug))));

        assertThat(titles).containsExactlyEntriesOf(PAGES);
    }

    @Test
    void theSidebarListsEveryReferencePage() {
        String sidebar = DocsSite.read(SIDEBAR);

        assertThat(PAGES.keySet()).allSatisfy(slug -> assertThat(sidebar).contains("slug: '" + slug + "'"));
    }

    // Commands.

    @Test
    void theCommandsIndexLinksEveryCommandPage() {
        String index = DocsSite.read(DocsSite.page("reference/commands"));

        assertThat(COMMANDS).allSatisfy((name, command) ->
                assertThat(index).contains("[`" + command + "`](/reference/commands/" + name + ")"));
    }

    @Test
    void theFragmentsGiveTheCommandPagesTheirFixedAnchors() {
        assertThat(COMMANDS.keySet()).allSatisfy(name ->
                assertThat(anchors(DocsSite.GENERATED.resolve("commands").resolve(name + ".md")))
                        .as(name).contains("usage", "options", "exit-codes"));
    }

    @Test
    void theCommandPagesAddNoHeadingThatTheFragmentOwns() {
        List<String> problems = new ArrayList<>();
        List<String> slugs = new ArrayList<>(List.of("reference/commands"));
        COMMANDS.keySet().forEach(name -> slugs.add("reference/commands/" + name));
        for (String slug : slugs) {
            for (int level = 1; level <= 6; level++) {
                for (String heading : DocsSite.headings(DocsSite.page(slug), level)) {
                    if (FRAGMENT_HEADINGS.contains(heading)) {
                        problems.add(slug + ": " + "#".repeat(level) + " " + heading);
                    }
                }
            }
        }
        assertThat(problems).isEmpty();
    }

    @Test
    void theRunnableCommandPagesRunTheirCommand() {
        assertThat(RUNNABLE).allSatisfy(name -> assertThat(examples(DocsSite.page("reference/commands/" + name)))
                .as(name).anySatisfy(fence -> assertThat(DocsCommandsTest.command(fence.lines().getFirst()) + " ")
                        .startsWith(COMMANDS.get(name) + " ")));
    }

    /**
     * mcp, upload and the two vex commands cannot run as examples (the vex commands need an SBOM and a config or a
     * VEX file in the run folder), so their pages show them in sh blocks, which DocsCommandsTest parses.
     */
    @Test
    void theMcpUploadAndVexPagesShowTheirCommandInShellBlocks() {
        for (String name : List.of("mcp", "upload", "vex-export", "vex-import")) {
            Path page = DocsSite.page("reference/commands/" + name);
            List<String> shown = DocsSite.fences(page).stream().filter(fence -> fence.language().equals("sh"))
                    .flatMap(fence -> DocsCommandsTest.commands(fence).stream())
                    .map(DocsCommandsTest.Command::text)
                    .toList();

            assertThat(shown).as(name).anyMatch(command -> command.startsWith(COMMANDS.get(name) + " "));
            assertThat(examples(page)).as(name).isEmpty();
        }
    }

    @Test
    void theUploadPageSaysWhereItSendsAndWhat() {
        String upload = DocsSite.read(DocsSite.page("reference/commands/upload"));

        assertThat(upload).contains("`--api-url`", "`WITNYX_API_URL`", "no default server", "`WITNYX_API_KEY`",
                "`--require-upload`", "`" + UploadClient.PATH + "`", "`metadata`", "`sbom`", "`report`", "`https`",
                "`no_server`");
        assertThat(upload).doesNotContain("app.witnyx.dev", "in development", "hosted");
    }

    // The configuration file.

    @Test
    void theConfigPageHasItsFixedAnchors() {
        assertThat(anchors(DocsSite.page("config")))
                .contains("all-fields", "version", "failon", "product", "securitytxturl", "notaffected");
    }

    /** After the field table, one section per top-level field of config-v1.json, in the schema's order. */
    @Test
    void theConfigPageHasOneSectionPerTopLevelFieldAfterTheTable() throws IOException {
        JsonNode schema = new ObjectMapper().readTree(DocsSite.read(
                DocsSite.GENERATED.resolve("schemas").resolve("config-v1.json")));
        List<String> fields = new ArrayList<>();
        schema.path("properties").fieldNames().forEachRemaining(field -> fields.add(field.toLowerCase(Locale.ROOT)));
        List<String> anchors = anchors(DocsSite.page("config"));

        assertThat(anchors).contains("all-fields");
        assertThat(anchors.subList(anchors.indexOf("all-fields") + 1, anchors.size())).isEqualTo(fields);
    }

    /**
     * Every yaml block of the config page loads with ConfigLoader. A block without a {@code version:} line is a
     * fragment, and the page says so; it gets {@code version: 1} in front.
     */
    @Test
    void everyYamlBlockOnTheConfigPageLoads() {
        Path page = DocsSite.page("config");
        List<String> problems = new ArrayList<>();
        int blocks = 0;
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            if (!fence.language().equals("yaml")) {
                continue;
            }
            blocks++;
            String yaml = String.join("\n", fence.lines()) + "\n";
            if (fence.lines().stream().noneMatch(line -> line.startsWith("version:"))) {
                yaml = "version: 1\n" + yaml;
            }
            try {
                new ConfigLoader().parse(yaml, "config:" + fence.line());
            } catch (WitnyxException e) {
                problems.add(DocsCommandsTest.fromRoot(page) + ":" + fence.line() + ": " + e.getMessage());
            }
        }

        assertThat(blocks).isGreaterThanOrEqualTo(6);
        assertThat(problems).isEmpty();
    }

    // Exit codes, report formats and schemas.

    @Test
    void theExitCodesPageHasItsFixedAnchors() {
        assertThat(anchors(DocsSite.page("reference/exit-codes")))
                .contains("exit-code-0", "exit-code-1", "exit-code-2");
    }

    @Test
    void theReportFormatsPageHasASectionPerFormatWithItsExampleAndItsOption() {
        Path page = DocsSite.page("reference/report-formats");
        Map<String, List<String>> sections = new LinkedHashMap<>();
        DocsCoverageTest.sections(page).forEach((heading, lines) -> sections.put(DocsSite.anchor(heading), lines));
        Map<String, String> examples = Map.of("text", "text-failing.txt", "markdown", "markdown-failing.md",
                "html", "html-failing.html", "json", "json-failing.json", "sarif", "sarif-failing.sarif.json");

        assertThat(sections.keySet()).containsSubsequence("text", "markdown", "html", "json", "sarif");
        assertThat(examples).allSatisfy((format, example) -> {
            assertThat(DocsCoverageTest.importProblem(page, DocsSite.GENERATED.resolve("examples").resolve(example)))
                    .as(example).isEmpty();
            assertThat(String.join("\n", sections.get(format))).as(format).contains("`--output " + format + "=");
        });
    }

    @Test
    void everySchemaPageNamesItsIdAndTheCommandThatPrintsIt() {
        assertThat(SCHEMAS.keySet()).allSatisfy(name -> {
            Path page = DocsSite.page("reference/schemas/" + name);
            assertThat(DocsSite.read(page)).as(name)
                    .contains("`https://witnyx.dev/schemas/" + name + "/v1.json`", "lang=\"json\"");
            assertThat(DocsSite.fences(page)).as(name).anySatisfy(fence ->
                    assertThat(fence.lines()).anyMatch(line -> line.contains("witnyx schema " + name)));
        });
    }

    // Examples and wording.

    @Test
    void theReferencePagesHaveEnoughRunnableExamples() {
        int examples = PAGES.keySet().stream().mapToInt(slug -> examples(DocsSite.page(slug)).size()).sum();

        assertThat(examples).isGreaterThanOrEqualTo(MIN_RUNNABLE_EXAMPLES);
    }

    /** The writing rules: "software bill of materials (SBOM)" at the first mention on a page. */
    @Test
    void theReferencePagesSpellOutSbomAtTheFirstMention() {
        List<String> problems = new ArrayList<>();
        for (String slug : PAGES.keySet()) {
            String text = DocsSite.read(DocsSite.page(slug));
            String body = text.substring(text.indexOf("\n---\n", 3) + 5);
            int first = body.indexOf("SBOM");
            if (first >= 0 && !body.substring(0, first).endsWith("software bill of materials (")) {
                problems.add(slug);
            }
        }
        assertThat(problems).isEmpty();
    }
}
