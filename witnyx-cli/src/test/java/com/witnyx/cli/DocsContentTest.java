package com.witnyx.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The wording rules of the docs site (Plan D, "Naming and claims", rulings 7 and 12). Every page and every generated
 * Markdown fragment is free of claim words, of the law's bare abbreviation, of test-only options, of the old docs
 * address and of long options written as plain text. Every text file of the site is free of invisible characters.
 * Each rule is tested on strings first.
 */
class DocsContentTest {

    /** The claim forms Witnyx never uses, in any letter case. "compliance" and a TLS "certificate" are not. */
    private static final Pattern CLAIM = Pattern.compile("(?i)\\b(?:complian(?:t|ce-ready)"
            + "|certif(?:y|ies|ied|ying|ication|ications)|guarantee(?:s|d|ing)?)\\b");

    /** The law's three-letter abbreviation as a whole word, spelled in two parts so this file has no bare copy. */
    private static final Pattern BARE_ABBREVIATION = Pattern.compile("\\b" + "C" + "RA" + "\\b");

    /** The docs addresses before docs.witnyx.dev: witnyx.com/docs, then docs.witnyx.com. */
    private static final Pattern OLD_DOCS = Pattern.compile("(?i)witnyx\\.com/docs\\b|docs\\.witnyx\\.com\\b");

    /** A long option as plain text, which Astro's smart punctuation turns into an en dash (ruling 12). */
    private static final Pattern PLAIN_OPTION = Pattern.compile("(?<![\\w`-])--[a-z][a-z0-9-]*");

    /** Folders of the site that are installed or built, never written by hand. */
    private static final Set<String> SKIPPED_FOLDERS = Set.of("node_modules", "dist", ".astro");

    /** Something a rule found, on a line of the text. */
    record Finding(int line, String text) {
    }

    // The rules, on text.

    static List<Finding> claimWords(String text) {
        return matches(CLAIM, lines(text), Function.identity());
    }

    static List<Finding> bareAbbreviations(String text) {
        return matches(BARE_ABBREVIATION, lines(text), Function.identity());
    }

    static List<Finding> oldDocsLinks(String text) {
        return matches(OLD_DOCS, lines(text), Function.identity());
    }

    static List<Finding> testOnlyOptions(String text, Set<String> options) {
        List<Finding> findings = new ArrayList<>();
        for (String option : options) {
            Pattern pattern = Pattern.compile("(?<![\\w-])" + Pattern.quote(option) + "(?![\\w-])");
            findings.addAll(matches(pattern, lines(text), Function.identity()));
        }
        findings.sort((a, b) -> Integer.compare(a.line(), b.line()));
        return findings;
    }

    static List<Finding> plainOptions(String text) {
        return matches(PLAIN_OPTION, prose(text), option -> "write option names in code: `" + option + "`");
    }

    static List<Finding> invisibleCharacters(String text) {
        List<Finding> findings = new ArrayList<>();
        List<String> lines = lines(text);
        for (int i = 0; i < lines.size(); i++) {
            int line = i + 1;
            lines.get(i).codePoints().filter(DocsCommandsTest::isInvisible)
                    .forEach(cp -> findings.add(new Finding(line, String.format("U+%04X", cp))));
        }
        return findings;
    }

    /** Every hidden option of every command: options for tests, which a page never names. */
    static Set<String> hiddenOptions() {
        Set<String> options = new TreeSet<>();
        addHidden(Main.commandLine(CliHarness.plain()), options);
        return options;
    }

    private static void addHidden(CommandLine command, Set<String> options) {
        for (CommandLine.Model.OptionSpec option : command.getCommandSpec().options()) {
            if (option.hidden()) {
                options.addAll(List.of(option.names()));
            }
        }
        command.getSubcommands().values().forEach(sub -> addHidden(sub, options));
    }

    /**
     * The text's lines with fenced blocks and inline code spans blanked, so that line numbers stay. Fences follow
     * the rules of {@code DocsSite.fences}; a code span is a run of backticks closed by a run of the same length on
     * the same line.
     */
    static List<String> prose(String text) {
        List<String> prose = new ArrayList<>();
        char fenceChar = 0;
        int open = 0;
        for (String line : lines(text)) {
            String trimmed = line.stripLeading();
            if (open > 0) {
                int run = run(trimmed, 0, fenceChar);
                if (run >= open && trimmed.substring(run).isBlank()) {
                    open = 0;
                }
                prose.add("");
            } else if (opensFence(trimmed)) {
                fenceChar = trimmed.charAt(0);
                open = run(trimmed, 0, fenceChar);
                prose.add("");
            } else {
                prose.add(withoutCodeSpans(line));
            }
        }
        return prose;
    }

    private static boolean opensFence(String trimmed) {
        if (trimmed.isEmpty() || trimmed.charAt(0) != '`' && trimmed.charAt(0) != '~') {
            return false;
        }
        int run = run(trimmed, 0, trimmed.charAt(0));
        return run >= 3 && (trimmed.charAt(0) == '~' || trimmed.indexOf('`', run) < 0);
    }

    private static String withoutCodeSpans(String line) {
        StringBuilder prose = new StringBuilder();
        int i = 0;
        while (i < line.length()) {
            if (line.charAt(i) != '`') {
                prose.append(line.charAt(i));
                i++;
                continue;
            }
            int run = run(line, i, '`');
            int close = i + run;
            while (close < line.length() && !(line.charAt(close) == '`' && run(line, close, '`') == run)) {
                close += line.charAt(close) == '`' ? run(line, close, '`') : 1;
            }
            if (close < line.length()) {
                prose.append(' ');
                i = close + run;
            } else {
                prose.append(line, i, i + run);
                i += run;
            }
        }
        return prose.toString();
    }

    private static int run(String text, int from, char c) {
        int end = from;
        while (end < text.length() && text.charAt(end) == c) {
            end++;
        }
        return end - from;
    }

    private static List<String> lines(String text) {
        return List.of(text.replace("\r\n", "\n").split("\n", -1));
    }

    private static List<Finding> matches(Pattern pattern, List<String> lines, Function<String, String> describe) {
        List<Finding> findings = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            Matcher matcher = pattern.matcher(lines.get(i));
            while (matcher.find()) {
                findings.add(new Finding(i + 1, describe.apply(matcher.group())));
            }
        }
        return findings;
    }

    // The files.

    /** Every page, then every Markdown fragment under {@link DocsSite#GENERATED}. Not the schema copies. */
    static List<Path> contentFiles() throws IOException {
        List<Path> files = new ArrayList<>(DocsSite.pages());
        if (Files.isDirectory(DocsSite.GENERATED)) {
            try (Stream<Path> generated = Files.walk(DocsSite.GENERATED)) {
                generated.filter(Files::isRegularFile).filter(p -> p.toString().endsWith(".md")).sorted()
                        .forEach(files::add);
            }
        }
        return files;
    }

    /**
     * Every file under {@code root} that people write or the generator writes: not under node_modules, dist or
     * .astro, and not a binary file (.woff2, .png, .ico, or the Finder's .DS_Store).
     */
    static List<Path> textFiles(Path root) throws IOException {
        List<Path> files = new ArrayList<>();
        if (!Files.isDirectory(root)) {
            return files;
        }
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                return SKIPPED_FOLDERS.contains(dir.getFileName().toString()) ? FileVisitResult.SKIP_SUBTREE
                        : FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                String name = file.getFileName().toString();
                boolean binary = name.equals(".DS_Store") || name.endsWith(".woff2") || name.endsWith(".png")
                        || name.endsWith(".ico");
                if (attrs.isRegularFile() && !binary) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        files.sort(null);
        return files;
    }

    /** Each finding of {@code rule} in each content file, as "path:line: text". */
    private static List<String> inContent(Function<String, List<Finding>> rule) throws IOException {
        List<String> problems = new ArrayList<>();
        for (Path file : contentFiles()) {
            for (Finding finding : rule.apply(DocsSite.read(file))) {
                problems.add(DocsCommandsTest.fromRoot(file) + ":" + finding.line() + ": " + finding.text());
            }
        }
        return problems;
    }

    // The rules, tested on strings.

    /** Only the claim forms: "compliance" and a TLS "certificate" are not claims. */
    @Test
    void theClaimRuleFindsEveryClaimForm() {
        String text = "Witnyx makes you compliant.\nBe compliance-ready.\nCertified; it certifies, we certify.\n"
                + "Certifying, a certification, two certifications.\n"
                + "We guarantee it; it is guaranteed, guarantees, guaranteeing.\nNot non-compliant either.";

        assertThat(claimWords(text)).containsExactly(new Finding(1, "compliant"), new Finding(2, "compliance-ready"),
                new Finding(3, "Certified"), new Finding(3, "certifies"), new Finding(3, "certify"),
                new Finding(4, "Certifying"), new Finding(4, "certification"), new Finding(4, "certifications"),
                new Finding(5, "guarantee"), new Finding(5, "guaranteed"), new Finding(5, "guarantees"),
                new Finding(5, "guaranteeing"), new Finding(6, "compliant"));
        assertThat(claimWords("It records evidence for compliance work and the Act's conformity assessment. "
                + "`--security-txt-url` needs a valid TLS certificate; certificates expire.")).isEmpty();
    }

    @Test
    void theAbbreviationRuleFindsOnlyTheWholeWord() {
        String bare = "C" + "RA";

        assertThat(bareAbbreviations("Under the " + bare + ", and (" + bare + ").")).containsExactly(
                new Finding(1, bare), new Finding(1, bare));
        assertThat(bareAbbreviations("the EU Cyber Resilience Act, " + bare + "N, S" + bare + "P, cra")).isEmpty();
    }

    @Test
    void theTestOnlyOptionsAreTheHiddenOnesAndTheRuleFindsThem() {
        Set<String> hidden = hiddenOptions();

        assertThat(hidden).contains("--osv-url", "--kev-url", "--euvd-url", "--eol-url")
                .doesNotContain("--api-url");
        assertThat(hidden).doesNotContain("--cache-dir", "--repo-dir", "--fail-on");
        assertThat(testOnlyOptions("Point `--kev-url` at a stub.\n```bash\nwitnyx check --osv-url=x\n```",
                hidden)).containsExactly(new Finding(1, "--kev-url"), new Finding(3, "--osv-url"));
        assertThat(testOnlyOptions("`--offline` uses the cache; the OSV URL is fixed.", hidden)).isEmpty();
    }

    @Test
    void theOldDocsAddressIsFound() {
        assertThat(oldDocsLinks("See https://witnyx.com/docs/config or witnyx.com/docs."))
                .containsExactly(new Finding(1, "witnyx.com/docs"), new Finding(1, "witnyx.com/docs"));
        assertThat(oldDocsLinks("See https://docs.witnyx.com/config."))
                .containsExactly(new Finding(1, "docs.witnyx.com"));
        assertThat(oldDocsLinks("See https://docs.witnyx.dev/config and https://witnyx.com.")).isEmpty();
    }

    /** Ruling 12: an option outside fences and code spans would become an en dash, so it is refused there only. */
    @Test
    void anOptionAsPlainTextIsFoundOutsideCodeOnly() {
        assertThat(plainOptions("Use --fail-on to choose.\nThen --strict.")).containsExactly(
                new Finding(1, "write option names in code: `--fail-on`"),
                new Finding(2, "write option names in code: `--strict`"));
        assertThat(plainOptions("Use `--fail-on` or ``check --strict``, as `witnyx check --offline` does."))
                .isEmpty();
        assertThat(plainOptions("```bash\nwitnyx check --fail-on eol\n```\n~~~\n--strict\n~~~\n````md\n"
                + "```console run exit=\"0\"\n$ witnyx check --offline\n```\n````\n")).isEmpty();
        assertThat(plainOptions("foo--bar, a -- b, ---\ntitle: x\n---\n| --- | --- |\n<!-- note -->")).isEmpty();
        assertThat(plainOptions("`check` --strict `--offline`")).containsExactly(
                new Finding(1, "write option names in code: `--strict`"));
        assertThat(plainOptions("```bash\nwitnyx check\n```\nNow --offline.")).containsExactly(
                new Finding(4, "write option names in code: `--offline`"));
    }

    @Test
    void invisibleCharactersAreFoundButTabsAndLineEndsAreNot() {
        String text = "a" + (char) 0x200B + "b\n\tc\r\nd" + (char) 0x00A0 + "e" + (char) 0x202E;

        assertThat(invisibleCharacters(text)).containsExactly(new Finding(1, "U+200B"), new Finding(3, "U+00A0"),
                new Finding(3, "U+202E"));
        assertThat(invisibleCharacters("Witnyx — “quotes” · → é\n")).isEmpty();
    }

    @Test
    void theTextFilesLeaveOutInstalledBuiltAndBinaryFiles(@TempDir Path root) throws IOException {
        for (String file : List.of("src/content/docs/index.mdx", "package.json", "node_modules/astro/x.js",
                "src/node_modules/y.js", "dist/index.html", ".astro/types.d.ts", "public/fonts/inter.woff2",
                "public/logo.png", "public/favicon.ico", ".DS_Store", "public/favicon.svg")) {
            Files.createDirectories(root.resolve(file).getParent());
            Files.writeString(root.resolve(file), "x");
        }

        assertThat(textFiles(root)).containsExactly(root.resolve("package.json"),
                root.resolve("public/favicon.svg"), root.resolve("src/content/docs/index.mdx"));
    }

    // The rules, on the site.

    @Test
    void theContentFilesIncludeTheHomePage() throws IOException {
        assertThat(contentFiles()).contains(DocsSite.page(""));
        assertThat(textFiles(DocsSite.ROOT)).contains(DocsSite.page(""));
    }

    @Test
    void noPageOrFragmentMakesAClaim() throws IOException {
        assertThat(inContent(DocsContentTest::claimWords)).isEmpty();
    }

    @Test
    void noPageOrFragmentUsesTheBareAbbreviation() throws IOException {
        assertThat(inContent(DocsContentTest::bareAbbreviations)).isEmpty();
    }

    @Test
    void noPageOrFragmentNamesATestOnlyOption() throws IOException {
        Set<String> hidden = hiddenOptions();
        assertThat(inContent(text -> testOnlyOptions(text, hidden))).isEmpty();
    }

    @Test
    void noPageOrFragmentLinksToTheOldDocsAddress() throws IOException {
        assertThat(inContent(DocsContentTest::oldDocsLinks)).isEmpty();
    }

    @Test
    void noPageOrFragmentWritesAnOptionAsPlainText() throws IOException {
        assertThat(inContent(DocsContentTest::plainOptions)).isEmpty();
    }

    @Test
    void noTextFileOfTheSiteHasInvisibleCharacters() throws IOException {
        List<String> problems = new ArrayList<>();
        for (Path file : textFiles(DocsSite.ROOT)) {
            String text;
            try {
                text = Files.readString(file, StandardCharsets.UTF_8);
            } catch (CharacterCodingException e) {
                problems.add(DocsCommandsTest.fromRoot(file) + ": not UTF-8 text; textFiles leaves out binary files by "
                        + "their extension");
                continue;
            }
            for (Finding finding : invisibleCharacters(text)) {
                problems.add(DocsCommandsTest.fromRoot(file) + ":" + finding.line() + ": " + finding.text());
            }
        }
        assertThat(problems).isEmpty();
    }
}
