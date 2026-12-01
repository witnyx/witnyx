package com.witnyx.cli;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The documentation site's files, as the docs tests see them (Plan D). Surefire runs the CLI tests in
 * witnyx-cli, so the repository root is "..", as {@code DocsCommandsTest} assumes.
 */
final class DocsSite {

    static final Path ROOT = Path.of("..", "docs", "site");
    static final Path CONTENT = ROOT.resolve("src").resolve("content").resolve("docs");
    static final Path GENERATED = ROOT.resolve("src").resolve("generated");
    static final Path PERMANENT_URLS = ROOT.resolve("permanent-urls.txt");

    /**
     * A fenced code block. {@code line} is the 1-based line of the opening fence. The info string after the fence
     * characters is split on spaces: the first word is the language, {@code key="value"} or {@code key=value} words
     * are attributes, and any other word is a flag. {@code lines} are the lines between the fences.
     */
    record Fence(Path file, int line, String language, Map<String, String> attributes, Set<String> flags,
                 List<String> lines) {
    }

    private DocsSite() {
    }

    /** Every {@code .md} and {@code .mdx} file under {@link #CONTENT}, sorted by path. */
    static List<Path> pages() {
        if (!Files.isDirectory(CONTENT)) {
            return List.of();
        }
        try (Stream<Path> files = Files.walk(CONTENT)) {
            return files.filter(Files::isRegularFile)
                    .filter(p -> p.toString().endsWith(".md") || p.toString().endsWith(".mdx"))
                    .sorted()
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * The page for a slug such as {@code "findings/exploited"}, {@code "cloud"}, or {@code ""} for the home page:
     * the one existing file among {@code <slug>.md}, {@code <slug>.mdx}, {@code <slug>/index.md} and
     * {@code <slug>/index.mdx}.
     *
     * @throws AssertionError when none or more than one exists
     */
    static Path page(String slug) {
        List<Path> candidates = slug.isEmpty()
                ? List.of(CONTENT.resolve("index.md"), CONTENT.resolve("index.mdx"))
                : List.of(CONTENT.resolve(slug + ".md"), CONTENT.resolve(slug + ".mdx"),
                        CONTENT.resolve(slug).resolve("index.md"), CONTENT.resolve(slug).resolve("index.mdx"));
        List<Path> found = candidates.stream().filter(Files::isRegularFile).toList();
        if (found.size() != 1) {
            throw new AssertionError("expected exactly one page for slug '" + slug + "', found " + found);
        }
        return found.getFirst();
    }

    /** The file as UTF-8 text with Windows line endings read as plain newlines. */
    static String read(Path file) {
        try {
            return Files.readString(file, StandardCharsets.UTF_8).replace("\r\n", "\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The {@code title:} value of the page's front matter, without surrounding quotes. */
    static String title(Path page) {
        String text = read(page);
        if (!text.startsWith("---\n")) {
            throw new AssertionError(page + " has no front matter");
        }
        int end = text.indexOf("\n---\n", 3);
        if (end < 0) {
            throw new AssertionError(page + " has no end to its front matter");
        }
        for (String line : text.substring(4, end).split("\n")) {
            if (line.startsWith("title:")) {
                String value = line.substring("title:".length()).strip();
                if (value.length() >= 2 && (value.startsWith("\"") && value.endsWith("\"")
                        || value.startsWith("'") && value.endsWith("'"))) {
                    value = value.substring(1, value.length() - 1);
                }
                return value;
            }
        }
        throw new AssertionError(page + " has no title in its front matter");
    }

    /** The text of each ATX heading of exactly {@code level} (2 for "## "), outside fenced blocks, in order. */
    static List<String> headings(Path page, int level) {
        String marker = "#".repeat(level) + " ";
        List<String> headings = new ArrayList<>();
        for (String line : linesOutsideFences(read(page))) {
            if (line.startsWith(marker)) {
                headings.add(line.substring(marker.length()).strip());
            }
        }
        return headings;
    }

    /**
     * The anchor Starlight gives a heading (github-slugger, for the ASCII headings this site uses): lower case,
     * every character other than a letter, a digit, a space, '-' or '_' removed, then each space replaced by '-'.
     */
    static String anchor(String heading) {
        StringBuilder slug = new StringBuilder();
        for (char c : heading.strip().toLowerCase(Locale.ROOT).toCharArray()) {
            if (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
                slug.append(c);
            } else if (c == ' ') {
                slug.append('-');
            }
        }
        return slug.toString();
    }

    /** Every fenced block of the page (CommonMark rules: ``` or ~~~, at least three, closed by a longer or equal run). */
    static List<Fence> fences(Path page) {
        List<Fence> fences = new ArrayList<>();
        String[] lines = read(page).split("\n", -1);
        int i = 0;
        while (i < lines.length) {
            String trimmed = lines[i].stripLeading();
            int run = fenceRun(trimmed);
            if (run == 0) {
                i++;
                continue;
            }
            char fenceChar = trimmed.charAt(0);
            String info = trimmed.substring(run).strip();
            int start = i;
            List<String> body = new ArrayList<>();
            i++;
            while (i < lines.length && !closes(lines[i].stripLeading(), fenceChar, run)) {
                body.add(lines[i]);
                i++;
            }
            i++;
            fences.add(fence(page, start + 1, info, body));
        }
        return fences;
    }

    private static Fence fence(Path page, int line, String info, List<String> body) {
        String language = "";
        Map<String, String> attributes = new LinkedHashMap<>();
        Set<String> flags = new LinkedHashSet<>();
        List<String> words = words(info);
        for (int w = 0; w < words.size(); w++) {
            String word = words.get(w);
            int eq = word.indexOf('=');
            if (w == 0 && eq < 0) {
                language = word;
            } else if (eq > 0) {
                String value = word.substring(eq + 1);
                if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                    value = value.substring(1, value.length() - 1);
                }
                attributes.put(word.substring(0, eq), value);
            } else {
                flags.add(word);
            }
        }
        return new Fence(page, line, language, Map.copyOf(attributes), Set.copyOf(flags), List.copyOf(body));
    }

    /** Words split on spaces, with a double-quoted value kept together, quotes included. */
    private static List<String> words(String info) {
        List<String> words = new ArrayList<>();
        StringBuilder word = new StringBuilder();
        boolean quoted = false;
        for (char c : info.toCharArray()) {
            if (c == '"') {
                quoted = !quoted;
                word.append(c);
            } else if (c == ' ' && !quoted) {
                if (!word.isEmpty()) {
                    words.add(word.toString());
                    word.setLength(0);
                }
            } else {
                word.append(c);
            }
        }
        if (!word.isEmpty()) {
            words.add(word.toString());
        }
        return words;
    }

    private static List<String> linesOutsideFences(String text) {
        List<String> outside = new ArrayList<>();
        String[] lines = text.split("\n", -1);
        char fenceChar = 0;
        int open = 0;
        for (String line : lines) {
            String trimmed = line.stripLeading();
            if (open == 0) {
                int run = fenceRun(trimmed);
                if (run > 0) {
                    fenceChar = trimmed.charAt(0);
                    open = run;
                } else {
                    outside.add(line);
                }
            } else if (closes(trimmed, fenceChar, open)) {
                open = 0;
            }
        }
        return outside;
    }

    /** The length of the opening fence run at the start of {@code trimmed}, or 0 when it is not a fence. */
    private static int fenceRun(String trimmed) {
        if (trimmed.isEmpty() || trimmed.charAt(0) != '`' && trimmed.charAt(0) != '~') {
            return 0;
        }
        char c = trimmed.charAt(0);
        int run = 0;
        while (run < trimmed.length() && trimmed.charAt(run) == c) {
            run++;
        }
        if (run < 3 || c == '`' && trimmed.substring(run).indexOf('`') >= 0) {
            return 0;
        }
        return run;
    }

    private static boolean closes(String trimmed, char fenceChar, int open) {
        int run = 0;
        while (run < trimmed.length() && trimmed.charAt(run) == fenceChar) {
            run++;
        }
        return run >= open && trimmed.substring(run).isBlank();
    }
}
