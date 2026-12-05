package com.witnyx.cli;

import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;
import picocli.CommandLine.Model.OptionSpec;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/**
 * The committed files under {@code docs/site/src/generated/} are exactly what {@link DocsGenerator} writes (Plan D,
 * Task 3), so a changed option, schema or golden report shows up as a docs diff in the same commit. Run with
 * {@code -Dwitnyx.docs.update=true} to rewrite them; the run then fails with "docs files updated; review the
 * diff", as {@code Golden} does.
 */
class DocsGeneratedTest {

    /** A long option written as plain text (ruling 12): the rule DocsContentTest applies outside fences and code. */
    private static final Pattern PLAIN_LONG_OPTION = Pattern.compile("(?<![\\w`-])--[a-z][a-z0-9-]*");

    /** An inline code span: a run of backticks, its text, and a run of the same length. */
    private static final Pattern CODE_SPAN = Pattern.compile("(?<!`)(`+)(?!`).*?(?<!`)\\1(?!`)");

    private static Map<String, String> files;

    @TempDir
    Path dir;

    @BeforeAll
    static void render() {
        files = DocsGenerator.render();
    }

    private static boolean updating() {
        return Boolean.getBoolean(DocsGenerator.UPDATE_PROPERTY);
    }

    /** Every regular file under {@code root}, as a path relative to it with '/' separators. */
    private static Set<String> filesUnder(Path root) {
        if (!Files.isDirectory(root)) {
            return Set.of();
        }
        try (Stream<Path> walk = Files.walk(root)) {
            Set<String> found = new TreeSet<>();
            // The Finder's .DS_Store is not a stray file of the generator (DocsContentTest skips it the same way).
            walk.filter(Files::isRegularFile)
                    .filter(file -> !file.getFileName().toString().equals(".DS_Store"))
                    .forEach(file -> found.add(root.relativize(file).toString().replace('\\', '/')));
            return found;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String readExactly(Path file) {
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A rendered file written to the test's folder, so DocsSite can read its headings and fences. */
    private Path page(String name) throws IOException {
        Path file = dir.resolve(name.replace('/', '-'));
        Files.writeString(file, files.get(name), StandardCharsets.UTF_8);
        return file;
    }

    /** The lines of the section under {@code ## heading}, up to the next "## " heading. */
    private static List<String> section(String markdown, String heading) {
        List<String> lines = new ArrayList<>();
        boolean inside = false;
        for (String line : markdown.split("\n")) {
            if (line.startsWith("## ")) {
                inside = line.equals("## " + heading);
            } else if (inside) {
                lines.add(line);
            }
        }
        return lines;
    }

    /** The first cell of each table row in {@code lines}, without the header and the delimiter row. */
    private static List<String> firstCells(List<String> lines) {
        List<String> cells = new ArrayList<>();
        List<String> rows = lines.stream().filter(line -> line.startsWith("| ")).toList();
        for (String row : rows.subList(Math.min(1, rows.size()), rows.size())) {
            cells.add(row.substring(2, row.indexOf(" |")));
        }
        return cells;
    }

    /**
     * Each long option written as plain text in {@code page}, as "line: option": outside fenced blocks, outside code
     * spans, and with backslash escapes read as plain characters, so an escaped backtick opens no code span.
     */
    private static List<String> plainLongOptions(Path page) {
        Set<Integer> fenced = new TreeSet<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (int line = fence.line(); line <= fence.line() + fence.lines().size() + 1; line++) {
                fenced.add(line);
            }
        }
        List<String> found = new ArrayList<>();
        String[] lines = DocsSite.read(page).split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            if (!fenced.contains(i + 1)) {
                String prose = CODE_SPAN.matcher(lines[i].replaceAll("\\\\.", " ")).replaceAll(" ");
                Matcher option = PLAIN_LONG_OPTION.matcher(prose);
                while (option.find()) {
                    found.add((i + 1) + ": " + option.group());
                }
            }
        }
        return found;
    }

    @Test
    void theCommittedFilesAreTheGeneratorsOutput() {
        if (updating()) {
            DocsGenerator.write(DocsSite.GENERATED);
            throw new AssertionError("docs files updated; review the diff: " + DocsSite.GENERATED);
        }
        List<String> stale = new ArrayList<>();
        files.forEach((name, content) -> {
            Path file = DocsSite.GENERATED.resolve(name);
            if (!Files.isRegularFile(file)) {
                stale.add("missing: " + name);
            } else if (!readExactly(file).equals(content)) {
                stale.add("out of date: " + name);
            }
        });
        assertThat(stale).as("run the CLI tests with -D%s=true and review the diff", DocsGenerator.UPDATE_PROPERTY)
                .isEmpty();
    }

    @Test
    void theGeneratedFolderHoldsNoOtherFile() {
        assumeFalse(updating(), "the update run deletes other files");

        assertThat(filesUnder(DocsSite.GENERATED)).containsExactlyElementsOf(new TreeSet<>(files.keySet()));
    }

    @Test
    void writeCreatesEveryFileAndDeletesOtherFiles() throws IOException {
        Files.createDirectories(dir.resolve("commands"));
        Files.writeString(dir.resolve("commands/old-command.md"), "gone");
        Files.writeString(dir.resolve("stray.txt"), "gone");
        Files.writeString(dir.resolve(".DS_Store"), "gone");
        Files.writeString(dir.resolve("config-fields.md"), "stale");

        DocsGenerator.write(dir);

        assertThat(filesUnder(dir)).containsExactlyElementsOf(new TreeSet<>(files.keySet()));
        assertThat(dir.resolve(".DS_Store")).doesNotExist();
        files.forEach((name, content) -> assertThat(readExactly(dir.resolve(name))).as(name).isEqualTo(content));
    }

    @Test
    void thereIsAFragmentForTheRootAndEveryCommandWithoutSubcommands() {
        assertThat(files.keySet().stream().filter(name -> name.startsWith("commands/")))
                .containsExactlyInAnyOrder("commands/witnyx.md", "commands/check.md", "commands/init.md",
                        "commands/cache-update.md", "commands/vex-export.md", "commands/vex-import.md",
                        "commands/schema.md", "commands/version.md", "commands/mcp.md", "commands/upload.md",
                        "commands/diff.md");
    }

    @Test
    void everyFileEndsWithOneNewlineAndHasNoCarriageReturn() {
        files.forEach((name, content) -> {
            assertThat(content).as(name).endsWith("\n").doesNotEndWith("\n\n").doesNotContain("\r");
        });
    }

    @Test
    void checkHasUsageArgumentsOptionsAndThreeExitCodes() throws IOException {
        Path check = page("commands/check.md");
        String text = files.get("commands/check.md");

        assertThat(DocsSite.headings(check, 2)).containsExactly("Usage", "Arguments", "Options", "Exit codes");
        assertThat(DocsSite.fences(check)).singleElement().satisfies(fence -> {
            assertThat(fence.language()).isEqualTo("text");
            assertThat(fence.lines()).singleElement().asString().startsWith("witnyx check [-hV] ")
                    .endsWith(" [SBOM]");
        });
        assertThat(firstCells(section(text, "Arguments"))).containsExactly("`SBOM`");
        assertThat(firstCells(section(text, "Options"))).contains("`--fail-on`", "`--agent`, `--no-agent`",
                "`-h`, `--help`", "`-V`, `--version`", "`--format`");
        assertThat(section(text, "Options")).contains("| Option | Value | Default | Description |")
                .anySatisfy(row -> assertThat(row).startsWith("| `--fail-on` | `RULES` |  | When to fail the build"))
                .anySatisfy(row -> assertThat(row).startsWith("| `--timeout` | `SECONDS` | `120` | "))
                .anySatisfy(row -> assertThat(row).startsWith("| `--output` | `FORMAT=PATH` (repeatable) |  | "));
        assertThat(firstCells(section(text, "Exit codes"))).containsExactly("0", "1", "2");
    }

    @Test
    void theRootListsItsSubcommandsAndItsStandardOptions() throws IOException {
        Path root = page("commands/witnyx.md");
        String text = files.get("commands/witnyx.md");

        assertThat(DocsSite.headings(root, 2)).containsExactly("Usage", "Options", "Subcommands", "Exit codes");
        assertThat(firstCells(section(text, "Options"))).containsExactly("`-h`, `--help`", "`-V`, `--version`",
                "`--format`");
        assertThat(firstCells(section(text, "Subcommands")))
                .containsExactly("`check`", "`diff`", "`upload`", "`init`", "`mcp`", "`cache`", "`vex`", "`schema`",
                        "`version`");
        assertThat(section(text, "Subcommands")).contains("| `cache` | Manage the cache of public data. |");
    }

    @Test
    void uploadHasExitCodesZeroAndTwoOnly() {
        assertThat(firstCells(section(files.get("commands/upload.md"), "Exit codes"))).containsExactly("0", "2");
        assertThat(files.get("commands/upload.md")).doesNotContain("## Arguments", "## Subcommands");
    }

    @Test
    void cacheUpdateIsNamedByItsFullCommand() {
        assertThat(files.get("commands/cache-update.md"))
                .startsWith("## Usage\n\n```text\nwitnyx cache update [-hV] ");
    }

    @Test
    void optionNamesInDescriptionsAreCodeSpans() {
        String check = files.get("commands/check.md");

        assertThat(section(check, "Options")).filteredOn(row -> row.startsWith("| `--strict` |")).singleElement()
                .asString().contains("unless a `--fail-on` rule triggered", "so `--offline` `--strict` never exits 0");
        assertThat(section(check, "Exit codes"))
                .contains("| 2 | Could not run, or the check was incomplete and `--strict` was set. |");
        assertThat(section(check, "Arguments")).anySatisfy(row -> assertThat(row)
                .contains("within the `--timeout` budget. Without it, the first match in `--repo-dir` of"));
        assertThat(section(files.get("commands/witnyx.md"), "Subcommands"))
                .anySatisfy(row -> assertThat(row).contains("unless `--require-upload` is given"));
        assertThat(files.get("config-fields.md"))
                .contains("`--product-name`, `--product-version` and `--support-until` win over this.");
    }

    @Test
    void noGeneratedMarkdownFileHasALongOptionOutsideCodeSpans() throws IOException {
        for (String name : files.keySet()) {
            if (name.endsWith(".md")) {
                assertThat(plainLongOptions(page(name))).as(name).isEmpty();
            }
        }
    }

    @Test
    void theRuleFindsLongOptionsWrittenAsPlainTextOnly() throws IOException {
        Path sample = dir.resolve("sample.md");
        Files.writeString(sample, "a --plain and `--code` and ``x --code2 x`` and a--b, -h, ---x, \\`--escaped\\`\n"
                + "```text\n--fenced\n```\n| `--fail-on` | --in-a-cell |\n");

        assertThat(plainLongOptions(sample)).containsExactly("1: --plain", "1: --escaped", "5: --in-a-cell");
    }

    /**
     * The Markdown files leave out the test-only options. The schema copies are exact, and upload-v1.json's
     * descriptions do name {@code --api-url}, so they are not checked here.
     */
    @Test
    void noHiddenOptionAppearsInAnyGeneratedMarkdownFile() {
        Set<String> hidden = new TreeSet<>();
        List<CommandLine> commands = new ArrayList<>(List.of(Main.commandLine(CliHarness.plain())));
        for (int i = 0; i < commands.size(); i++) {
            for (OptionSpec option : commands.get(i).getCommandSpec().options()) {
                if (option.hidden()) {
                    hidden.addAll(List.of(option.names()));
                }
            }
            commands.addAll(commands.get(i).getSubcommands().values());
        }

        assertThat(hidden).contains("--osv-url").doesNotContain("--api-url");
        assertThat(files.keySet()).filteredOn(name -> name.endsWith(".md")).hasSize(14);
        files.forEach((name, content) -> {
            if (name.endsWith(".md")) {
                assertThat(content).as(name).doesNotContain(hidden);
            }
        });
    }

    @Test
    void configFieldsListEveryFieldInSchemaOrder() {
        String fields = files.get("config-fields.md");

        assertThat(fields).startsWith("| Field | Type | Description |\n|---|---|---|\n");
        assertThat(firstCells(List.of(fields.split("\n")))).containsExactly("`version`", "`failOn`", "`product`",
                "`product.name`", "`product.version`", "`product.supportUntil`", "`securityTxtUrl`", "`notAffected`",
                "`notAffected[].id`",
                "`notAffected[].component`", "`notAffected[].justification`", "`notAffected[].note`",
                "`notAffected[].assessedBy`", "`notAffected[].approvedBy`", "`notAffected[].approvedOn`",
                "`notAffected[].expires`");
        assertThat(fields).contains("| `version` | integer | Required. The format version; always 1. |\n",
                "| `failOn` | string, array of string or null | When to fail the build, as with `--fail-on`. ",
                "| `product.version` | string, number, boolean or null |  |\n",
                "| `notAffected` | array of object or null | ",
                "| `notAffected[].justification` | string | Required. One of `component_not_present`, ",
                "plain http is accepted only for localhost, 127.0.0.1 or \\[::1\\]. It may not contain a user name, "
                        + "password, query or fragment, because the URL is written into every report. |\n");
    }

    @Test
    void schemasAndExamplesAreExactCopies() {
        for (String name : Schemas.NAMES) {
            assertThat(files.get("schemas/" + name + "-v1.json")).as(name).isEqualTo(Schemas.get(name));
        }
        assertThat(files.get("examples/text-failing.txt")).isEqualTo(TestResources.text("/golden/text/failing.txt"));
        assertThat(files.get("examples/sarif-failing.sarif.json"))
                .isEqualTo(TestResources.text("/golden/sarif/failing.sarif.json"));
        assertThat(files.keySet().stream().filter(name -> name.startsWith("examples/"))).containsExactlyInAnyOrder(
                "examples/text-failing.txt", "examples/text-passing.txt", "examples/text-incomplete.txt",
                "examples/text-assessed.txt",
                "examples/markdown-failing.md", "examples/html-failing.html", "examples/json-failing.json",
                "examples/sarif-failing.sarif.json", "examples/diff-text.txt", "examples/diff-markdown.md",
                "examples/diff-json.json");
        assertThat(files.get("examples/diff-text.txt")).isEqualTo(TestResources.text("/golden/diff/full.txt"));
    }

    @Test
    void tableCellsEscapeMarkdownAndHtml() {
        assertThat(DocsGenerator.cell("a\\b `c` *d* _e_ [f] g|h <i> & j"))
                .isEqualTo("a\\\\b \\`c\\` \\*d\\* \\_e\\_ \\[f\\] g\\|h &lt;i&gt; &amp; j");
        assertThat(DocsGenerator.cell("quality:<min %> or none")).isEqualTo("quality:&lt;min %&gt; or none");
        assertThatThrownBy(() -> DocsGenerator.cell("two\nlines")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void codeSpansEscapeOnlyThePipe() {
        assertThat(DocsGenerator.code("--output")).isEqualTo("`--output`");
        assertThat(DocsGenerator.code("a|b_<c>*")).isEqualTo("`a\\|b_<c>*`");
        assertThatThrownBy(() -> DocsGenerator.code("a`b")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void proseWrapsLongOptionNamesKeepsCodeSpansAndEscapesTheRest() {
        assertThat(DocsGenerator.prose("With --help: text (the default) or json."))
                .isEqualTo("With `--help`: text (the default) or json.");
        assertThat(DocsGenerator.prose("Use --output sarif=x.sarif or --fail-on=high; not -h, a--b or ---x."))
                .isEqualTo("Use `--output` sarif=x.sarif or `--fail-on`=high; not -h, a--b or ---x.");
        assertThat(DocsGenerator.prose("Kept: `--fail-on` and ``a|b``; WITNYX_API_KEY, <min %> & [::1]."))
                .isEqualTo("Kept: `--fail-on` and ``a\\|b``; WITNYX\\_API\\_KEY, &lt;min %&gt; &amp; \\[::1\\].");
        assertThat(DocsGenerator.prose("A lone ` backtick, then --no-agent."))
                .isEqualTo("A lone \\` backtick, then `--no-agent`.");
        assertThatThrownBy(() -> DocsGenerator.prose("two\nlines")).isInstanceOf(IllegalArgumentException.class);
    }
}
