package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.report.FindingKind;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the reference covers (Plan D, Task 5). The permanent URL list is the one the code implies; the errors page has
 * a section for every error code and the exit-codes page one for every exit code a command can return; every
 * generated command fragment, the field table and every schema copy is imported by its page. A new finding kind,
 * error code, exit code, command or schema fails here until the list and the pages change with it.
 */
class DocsCoverageTest {

    /** The three parts of each error code's section, in order. */
    static final List<String> ERROR_PARTS = List.of("What it means", "Likely causes", "How to fix it");

    /**
     * An import line of an MDX page: {@code import { Content as Name } from '...';} for a Markdown fragment, or
     * {@code import name from '...';} for a raw copy.
     */
    private static final Pattern IMPORT = Pattern.compile(
            "^import\\s+(?:\\{\\s*Content\\s+as\\s+(\\w+)\\s*}|(\\w+))\\s+from\\s+'([^']+)';\\s*$", Pattern.MULTILINE);

    /** What a page imports: the file, resolved from the page's folder, and how the page must use it. */
    record Import(Path file, String use) {
    }

    /**
     * The permanent URLs, built from the code in the header's order: the finding pages in {@code FindingKind} order,
     * the config page, the exit codes, then one errors-page anchor per {@code ErrorCode}.
     */
    static List<String> permanentUrls() {
        List<String> urls = new ArrayList<>();
        for (FindingKind kind : FindingKind.values()) {
            urls.add(DocsUrls.finding(kind));
        }
        urls.add(DocsUrls.CONFIG);
        urls.add(DocsUrls.BASE + "/reference/exit-codes");
        for (ErrorCode code : ErrorCode.values()) {
            urls.add(DocsUrls.BASE + "/reference/errors#" + DocsSite.anchor(code.id()));
        }
        return urls;
    }

    /** Every import of {@code text}, a page in {@code folder}; a {@code ?raw} suffix is not part of the file. */
    static List<Import> imports(String text, Path folder) {
        List<Import> imports = new ArrayList<>();
        Matcher m = IMPORT.matcher(text);
        while (m.find()) {
            String target = m.group(3);
            int query = target.indexOf('?');
            Path file = folder.resolve(query < 0 ? target : target.substring(0, query)).normalize();
            imports.add(new Import(file, m.group(1) != null ? "<" + m.group(1) + " />" : "{" + m.group(2) + "}"));
        }
        return imports;
    }

    /**
     * What is wrong between {@code page} and {@code file}: the page does not import the file, or does not use what
     * it imports. Empty when it imports and uses it.
     */
    static Optional<String> importProblem(Path page, Path file) {
        Path target = file.normalize();
        String text = DocsSite.read(page);
        for (Import found : imports(text, page.getParent())) {
            if (found.file().equals(target)) {
                return text.contains(found.use()) ? Optional.empty()
                        : Optional.of(DocsCommandsTest.fromRoot(page) + " imports " + DocsCommandsTest.fromRoot(target)
                        + " but never uses " + found.use());
            }
        }
        return Optional.of(DocsCommandsTest.fromRoot(page) + " does not import " + DocsCommandsTest.fromRoot(target));
    }

    /** The page's lines outside fenced blocks, in order. */
    static List<String> prose(Path page) {
        Set<Integer> fenced = new HashSet<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (int n = fence.line(); n <= fence.line() + fence.lines().size() + 1; n++) {
                fenced.add(n);
            }
        }
        String[] lines = DocsSite.read(page).split("\n", -1);
        List<String> prose = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            if (!fenced.contains(i + 1)) {
                prose.add(lines[i]);
            }
        }
        return prose;
    }

    /** The prose lines of each level-2 section, by its heading, in page order. */
    static Map<String, List<String>> sections(Path page) {
        Map<String, List<String>> sections = new LinkedHashMap<>();
        List<String> current = null;
        for (String line : prose(page)) {
            if (line.startsWith("## ")) {
                current = new ArrayList<>();
                sections.put(line.substring(3).strip(), current);
            } else if (current != null) {
                current.add(line);
            }
        }
        return sections;
    }

    /** The page for {@code slug}, or empty when there is none. */
    private static Optional<Path> pageOf(String slug) {
        try {
            return Optional.of(DocsSite.page(slug));
        } catch (AssertionError e) {
            return Optional.empty();
        }
    }

    /** The anchors of every heading of the page, levels 2 to 6. */
    private static Set<String> anchors(Path page) {
        Set<String> anchors = new LinkedHashSet<>();
        for (int level = 2; level <= 6; level++) {
            DocsSite.headings(page, level).forEach(heading -> anchors.add(DocsSite.anchor(heading)));
        }
        return anchors;
    }

    /** The command and every command below it, once each, depth first. */
    private static List<CommandLine> commandTree(CommandLine command) {
        List<CommandLine> all = new ArrayList<>(List.of(command));
        for (CommandLine sub : new LinkedHashSet<>(command.getSubcommands().values())) {
            all.addAll(commandTree(sub));
        }
        return all;
    }

    /** The names of the files in {@code folder} that end with {@code suffix}, without it, sorted. */
    private static List<String> names(Path folder, String suffix) throws IOException {
        try (Stream<Path> files = Files.list(folder)) {
            return files.map(file -> file.getFileName().toString())
                    .filter(name -> name.endsWith(suffix))
                    .map(name -> name.substring(0, name.length() - suffix.length()))
                    .sorted()
                    .toList();
        }
    }

    // The helpers, on samples.

    @Test
    void anImportIsTakenFromThePageFolderAndMustBeUsed(@TempDir Path dir) throws IOException {
        Path folder = Files.createDirectories(dir.resolve("src").resolve("content").resolve("docs"));
        Path page = folder.resolve("page.mdx");
        Files.writeString(page, "---\ntitle: Sample\n---\n\n"
                + "import { Content as Fragment } from '../../generated/commands/check.md';\n"
                + "import schema from '../../generated/schemas/report-v1.json?raw';\n"
                + "import { Code } from '@astrojs/starlight/components';\n\n<Fragment />\n", StandardCharsets.UTF_8);
        Path fragment = dir.resolve("src/generated/commands/check.md");
        Path schema = dir.resolve("src/generated/schemas/report-v1.json");

        assertThat(imports(DocsSite.read(page), folder)).containsExactly(
                new Import(fragment.normalize(), "<Fragment />"), new Import(schema.normalize(), "{schema}"));
        assertThat(importProblem(page, fragment)).isEmpty();
        assertThat(importProblem(page, schema).orElseThrow()).endsWith("but never uses {schema}");
        assertThat(importProblem(page, dir.resolve("src/generated/config-fields.md")).orElseThrow())
                .contains("does not import");
    }

    @Test
    void sectionsSkipFencedBlocks(@TempDir Path dir) throws IOException {
        Path page = dir.resolve("page.md");
        Files.writeString(page, "---\ntitle: Sample\n---\n\nIntro.\n\n## One\n\n### Part\n\n"
                + "```md\n## Not a section\n```\n\nText.\n\n## Two\n\nMore.\n", StandardCharsets.UTF_8);

        Map<String, List<String>> sections = sections(page);

        assertThat(sections.keySet()).containsExactly("One", "Two");
        assertThat(sections.get("One")).contains("### Part", "Text.").doesNotContain("## Not a section");
        assertThat(sections.get("Two")).contains("More.");
    }

    // The permanent URLs.

    @Test
    void thePermanentUrlListIsTheOneTheCodeImplies() {
        assertThat(DocsSite.read(DocsSite.PERMANENT_URLS)).isEqualTo(String.join("\n", permanentUrls()) + "\n");
    }

    @Test
    void theListStartsWithTheFindingsAndEndsWithTheErrorCodes() {
        List<String> urls = permanentUrls();

        assertThat(urls).doesNotHaveDuplicates().allMatch(url -> url.startsWith("https://docs.witnyx.dev/"))
                .noneMatch(url -> url.endsWith("/"));
        assertThat(urls.getFirst()).isEqualTo("https://docs.witnyx.dev/findings/exploited");
        assertThat(urls.get(FindingKind.values().length)).isEqualTo("https://docs.witnyx.dev/config");
        assertThat(urls.get(FindingKind.values().length + 1))
                .isEqualTo("https://docs.witnyx.dev/reference/exit-codes");
        assertThat(urls.get(FindingKind.values().length + 2))
                .isEqualTo("https://docs.witnyx.dev/reference/errors#wx-sbom-not-found");
        assertThat(urls.getLast()).isEqualTo("https://docs.witnyx.dev/reference/errors#wx-internal");
    }

    /** Every permanent URL names a page, and an anchor of it when it has one. */
    @Test
    void everyPermanentUrlNamesAPageAndAHeading() {
        List<String> missing = new ArrayList<>();
        for (String url : permanentUrls()) {
            String path = url.substring(DocsUrls.BASE.length() + 1);
            int hash = path.indexOf('#');
            String slug = hash < 0 ? path : path.substring(0, hash);
            Optional<Path> page = pageOf(slug);
            if (page.isEmpty()) {
                missing.add(url + ": no page");
            } else if (hash >= 0 && !anchors(page.get()).contains(path.substring(hash + 1))) {
                missing.add(url + ": no such heading in " + page.get());
            }
        }
        assertThat(missing).isEmpty();
    }

    // Error codes and exit codes.

    @Test
    void theErrorsPageHasOneSectionPerErrorCodeInOrder() {
        assertThat(DocsSite.headings(DocsSite.page("reference/errors"), 2))
                .containsExactlyElementsOf(Arrays.stream(ErrorCode.values()).map(ErrorCode::id).toList());
    }

    /** Each section: what it means, likely causes, how to fix it, and whether running again unchanged can help. */
    @Test
    void everyErrorSectionHasItsThreePartsAndSaysWhetherRunningAgainHelps() {
        List<String> problems = new ArrayList<>();
        sections(DocsSite.page("reference/errors")).forEach((code, lines) -> {
            List<String> parts = lines.stream().filter(line -> line.startsWith("### "))
                    .map(line -> line.substring(4).strip()).toList();
            if (!parts.equals(ERROR_PARTS)) {
                problems.add(code + " has the parts " + parts);
            }
            if (!String.join(" ", lines).contains("again unchanged")) {
                problems.add(code + " does not say whether running again unchanged can help");
            }
        });
        assertThat(problems).isEmpty();
    }

    /** {@code HelpJson.reference} over every command gives the exit codes; the page has a section for each. */
    @Test
    void theExitCodesPageHasASectionForEveryExitCodeOfEveryCommand() {
        SortedSet<Integer> codes = new TreeSet<>();
        for (CommandLine command : commandTree(Main.commandLine(CliHarness.plain()))) {
            HelpJson.reference(command.getCommandSpec()).exitCodes().forEach(exit -> codes.add(exit.code()));
        }
        List<String> sections = DocsSite.headings(DocsSite.page("reference/exit-codes"), 2).stream()
                .filter(heading -> heading.matches("Exit code [0-9]+"))
                .toList();

        assertThat(codes).isNotEmpty();
        assertThat(sections).containsExactlyElementsOf(codes.stream().map(code -> "Exit code " + code).toList());
    }

    // Generated files and the pages that import them.

    @Test
    void everyCommandFragmentIsImportedByItsPage() throws IOException {
        List<String> fragments = names(DocsSite.GENERATED.resolve("commands"), ".md");
        List<String> problems = new ArrayList<>();
        for (String name : fragments) {
            String slug = name.equals("witnyx") ? "reference/commands" : "reference/commands/" + name;
            importProblem(DocsSite.page(slug), DocsSite.GENERATED.resolve("commands").resolve(name + ".md"))
                    .ifPresent(problems::add);
        }

        assertThat(fragments).contains("witnyx", "check");
        assertThat(problems).isEmpty();
    }

    @Test
    void everySchemaCopyIsImportedByItsPage() throws IOException {
        List<String> schemas = names(DocsSite.GENERATED.resolve("schemas"), "-v1.json");
        List<String> problems = new ArrayList<>();
        for (String name : schemas) {
            importProblem(DocsSite.page("reference/schemas/" + name),
                    DocsSite.GENERATED.resolve("schemas").resolve(name + "-v1.json")).ifPresent(problems::add);
        }

        assertThat(schemas).contains("report", "error");
        assertThat(problems).isEmpty();
    }

    @Test
    void theConfigPageImportsTheFieldTable() {
        assertThat(importProblem(DocsSite.page("config"), DocsSite.GENERATED.resolve("config-fields.md"))).isEmpty();
    }
}
