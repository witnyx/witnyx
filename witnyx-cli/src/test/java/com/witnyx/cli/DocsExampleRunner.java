package com.witnyx.cli;

import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import picocli.CommandLine;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Runs the runnable examples of the docs site (Plan D, "Runnable examples"; ruling 6). A runnable example is a
 * {@code console} block with the flag {@code run}: its first line is {@code $ witnyx ...}, the other lines are
 * the output it shows, and attributes say the exit code, the SBOM, the old SBOM for diff, the OSV answer and the
 * stream.
 *
 * <p>The command runs in process through {@link CliHarness}, in a fresh run folder, against stub feeds. It sees the
 * run folder as a reader's shell sees its current folder: the runner appends the options a reader never sees, and a
 * relative path in the command (check's SBOM, {@code --config}, the file of {@code --output}, diff's files) is taken
 * from the run folder, because the JVM's working folder is {@code witnyx-cli}.
 *
 * <p>The runner serves OSV and endoflife.date itself. OSV's answer fits the SBOM. The end-of-life sample's dates
 * after the day it was taken move to 2099-12-31, because check compares them with the real clock: the sample's
 * near dates would otherwise change an example's output on the day they come.
 */
final class DocsExampleRunner {

    private static final String PROMPT = DocsCommandsTest.PROMPT;
    private static final Set<String> ATTRIBUTES = Set.of("exit", "sbom", "old-sbom", "osv", "stream");
    private static final Set<String> FLAGS = Set.of("run", "excerpt");
    private static final String SBOMS = "/sboms/";
    private static final String LOG4SHELL = "GHSA-jfh8-c2jp-5v3q";
    /** The package in which the OSV stub knows Log4Shell by default, without version and qualifiers. */
    private static final String LOG4J_CORE = "pkg:maven/org.apache.logging.log4j/log4j-core";
    private static final Pattern INSTANT =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z");
    private static final Pattern DATE = Pattern.compile("\\b[0-9]{4}-[0-9]{2}-[0-9]{2}\\b");
    /** A JSON string that is exactly a date, such as {@code "2027-07-31"}. */
    private static final Pattern DATE_VALUE = Pattern.compile("\"([0-9]{4}-[0-9]{2}-[0-9]{2})\"");
    private static final String EOL_SAMPLE = "/eol/products-full-sample.json";
    /** Where the end-of-life stub moves the sample's later dates: no run sees that day come, or come within 90 days. */
    static final String FAR_FUTURE = "2099-12-31";
    /** The day the end-of-life sample was taken (its generated_at). Every run is later. */
    static final LocalDate EOL_SAMPLE_DATE = takenOn(TestResources.text(EOL_SAMPLE));
    /** Characters a shell would read as more than a word: pipes, redirections, variables, globs, escapes. */
    private static final String SHELL_SYNTAX = "|&;<>()$`\\*?[]{}~!";
    private static final String NO_SHELL = "a runnable example runs one witnyx command with no pipe, "
            + "redirection, variable, glob or comment";
    private static final String MAY_RUN = "runnable examples run check, diff, cache update, init, version and "
            + "schema, and any command with --help";

    /** The commands that may run, with the options the runner appends to each, which a shown command must not give. */
    private static final Map<String, List<String>> APPENDED = Map.of(
            "check", List.of("--osv-url", "--kev-url", "--euvd-url", "--eol-url", "--cache-dir", "--repo-dir"),
            "cache update", List.of("--kev-url", "--euvd-url", "--eol-url", "--cache-dir"),
            "init", List.of("--repo-dir"),
            "version", List.of("--cache-dir"),
            "schema", List.of(),
            "diff", List.of());

    /** One example as its block gives it: the command after the prompt and its arguments after "witnyx". */
    private record Example(String command, List<String> arguments, String name, boolean help, int exit,
                           String sbom, String oldSbom, boolean noVulnerabilities, boolean standardError,
                           boolean excerpt, List<String> shown) {
    }

    private DocsExampleRunner() {
    }

    /**
     * Whether the block is meant as a runnable example: it has the flag {@code run}, or {@code run} stands where the
     * language goes, or it has a word that only a runnable example takes ({@code excerpt}, {@code exit}, {@code sbom},
     * {@code old-sbom}, {@code osv}, {@code stream}). {@link #problems} then says what is wrong with it, so a mistyped
     * block fails instead of being skipped.
     */
    static boolean isExample(DocsSite.Fence fence) {
        return fence.flags().contains("run") || "run".equals(fence.language()) || fence.flags().contains("excerpt")
                || fence.attributes().keySet().stream().anyMatch(ATTRIBUTES::contains);
    }

    /** What is wrong with the block as a runnable example, each problem starting with its page and line. */
    static List<String> problems(DocsSite.Fence fence) {
        List<String> problems = new ArrayList<>();
        read(fence, problems);
        return problems;
    }

    /**
     * Runs the example in {@code runFolder}, a fresh empty folder, and says what is wrong: the block's problems (then
     * nothing runs), a wrong exit code, or shown output that the actual output does not match. Empty when it passed.
     */
    static List<String> run(DocsSite.Fence fence, Path runFolder) {
        List<String> problems = new ArrayList<>();
        Example example = read(fence, problems);
        if (!problems.isEmpty()) {
            return problems;
        }
        return compare(fence, example, execute(example, runFolder), runFolder);
    }

    /**
     * The text as the comparison sees it, on both sides: Windows line ends become plain ones; a path in the run folder
     * loses the folder, and the folder alone becomes "." (by its path and by its real path); every UTC instant becomes
     * {@code <instant>}; every other date after {@link #EOL_SAMPLE_DATE} becomes {@code <future date>}, so a page may
     * show the sample's own date where the stub has {@link #FAR_FUTURE}; trailing spaces and empty last lines go.
     */
    static String normalise(String text, Path runFolder) {
        String normalised = text.replace("\r\n", "\n");
        String separator = runFolder.getFileSystem().getSeparator();
        for (String folder : folderNames(runFolder)) {
            normalised = normalised.replace(folder + separator, "").replace(folder, ".");
        }
        normalised = INSTANT.matcher(normalised).replaceAll("<instant>");
        normalised = DATE.matcher(normalised).replaceAll(date -> isFuture(date.group()) ? "<future date>"
                : Matcher.quoteReplacement(date.group()));
        List<String> lines = new ArrayList<>();
        for (String line : normalised.split("\n", -1)) {
            lines.add(line.replaceAll(" +$", ""));
        }
        while (!lines.isEmpty() && lines.getLast().isEmpty()) {
            lines.removeLast();
        }
        return String.join("\n", lines);
    }

    private static boolean isFuture(String date) {
        try {
            return LocalDate.parse(date).isAfter(EOL_SAMPLE_DATE);
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * The end-of-life sample as the stub serves it: every date value after {@code taken} becomes {@link #FAR_FUTURE},
     * and the others stay. Check compares a release's end of life (and its 90-day warning, and paid support) with the
     * real clock, so only dates that no run reaches keep the output the same on every day; dates up to {@code taken}
     * are past for every run.
     */
    static String eolSample(String json, LocalDate taken) {
        return DATE_VALUE.matcher(json).replaceAll(date -> LocalDate.parse(date.group(1)).isAfter(taken)
                ? "\"" + FAR_FUTURE + "\"" : Matcher.quoteReplacement(date.group()));
    }

    /** The day of the sample's {@code generated_at}. */
    private static LocalDate takenOn(String json) {
        Matcher generated = Pattern.compile("\"generated_at\"\\s*:\\s*\"([0-9]{4}-[0-9]{2}-[0-9]{2})T").matcher(json);
        if (!generated.find()) {
            throw new IllegalStateException(EOL_SAMPLE + " has no generated_at");
        }
        return LocalDate.parse(generated.group(1));
    }

    /** The run folder's absolute path and its real path, the longer first: on macOS one contains the other. */
    private static List<String> folderNames(Path runFolder) {
        Set<String> names = new LinkedHashSet<>();
        names.add(runFolder.toAbsolutePath().normalize().toString());
        try {
            names.add(runFolder.toRealPath().toString());
        } catch (IOException e) {
            // A folder that does not exist has no real path; its absolute path is enough.
        }
        return names.stream().sorted(Comparator.comparingInt(String::length).reversed()).toList();
    }

    /** Reads the block into an example, adding each problem to {@code problems}; null when it cannot be read. */
    private static Example read(DocsSite.Fence fence, List<String> problems) {
        String at = where(fence);
        if (!fence.flags().contains("run")) {
            problems.add(at + "the flag run is missing");
        }
        if (!"console".equals(fence.language())) {
            problems.add(at + "the language of a runnable example is console, not '" + fence.language() + "'");
        }
        for (String flag : fence.flags()) {
            if (!FLAGS.contains(flag)) {
                problems.add(at + "unknown flag '" + flag + "'; a runnable example takes run and excerpt");
            }
        }
        for (String attribute : fence.attributes().keySet()) {
            if (!ATTRIBUTES.contains(attribute)) {
                problems.add(at + "unknown attribute '" + attribute + "'; a runnable example takes exit, sbom, "
                        + "old-sbom, osv and stream");
            }
        }
        int exit = exitCode(fence, at, problems);
        String sbom = fence.attributes().get("sbom");
        String oldSbom = fence.attributes().get("old-sbom");
        for (String attribute : List.of("sbom", "old-sbom")) {
            String file = fence.attributes().get(attribute);
            if (file != null && (file.isEmpty() || file.contains("/") || file.contains("\\")
                    || DocsExampleRunner.class.getResource(SBOMS + file) == null)) {
                problems.add(at + attribute + "=\"" + file + "\" is not a file under " + SBOMS
                        + " in the core test resources");
            }
        }
        String osv = fence.attributes().get("osv");
        if (osv != null && !osv.equals("none")) {
            problems.add(at + "osv=\"" + osv + "\" is not allowed; the only value is \"none\"");
        }
        String stream = fence.attributes().getOrDefault("stream", "out");
        if (!stream.equals("out") && !stream.equals("err")) {
            problems.add(at + "stream=\"" + stream + "\" is not allowed; it is \"out\" (the default) or \"err\"");
        }

        List<String> lines = fence.lines();
        if (lines.isEmpty() || !lines.getFirst().startsWith(PROMPT + "witnyx ")) {
            problems.add(at + "the first line is not the command; it starts with \"" + PROMPT + "witnyx \"");
            return null;
        }
        for (int i = 1; i < lines.size(); i++) {
            if (lines.get(i).startsWith(PROMPT)) {
                problems.add(at + "a runnable example runs one command, but line " + (fence.line() + 1 + i)
                        + " starts with \"" + PROMPT + "\" too");
            }
        }
        String command = lines.getFirst().substring(PROMPT.length()).strip();
        String syntax = shellSyntax(command);
        if (syntax != null) {
            problems.add(at + "the command uses shell syntax ('" + syntax + "'); " + NO_SHELL);
            return null;
        }
        List<String> arguments = DocsCommandsTest.arguments(command);
        boolean help = arguments.contains("--help") || arguments.contains("-h");
        String name = name(arguments);
        if (!help && !APPENDED.containsKey(name)) {
            problems.add(at + "'" + command + "' may not run; " + MAY_RUN);
        } else if (!help) {
            for (String option : APPENDED.get(name)) {
                if (gives(arguments, option)) {
                    problems.add(at + "the runner appends " + option + " to " + name
                            + ", so the shown command must not give it");
                }
            }
            if (name.equals("check") && gives(arguments, "--security-txt-url")) {
                problems.add(at + "--security-txt-url fetches from the network, so a runnable example must not "
                        + "give it");
            }
            if (name.equals("check") || name.equals("diff")) {
                paths(name, arguments, path -> {
                    Path relative = Path.of(path);
                    if (relative.isAbsolute() || relative.normalize().startsWith("..")) {
                        problems.add(at + "the path '" + path + "' must be relative and stay in the run folder");
                    }
                    return path;
                });
            }
        }
        return new Example(command, arguments, name, help, exit, sbom, oldSbom, "none".equals(osv),
                stream.equals("err"), fence.flags().contains("excerpt"), lines.subList(1, lines.size()));
    }

    private static int exitCode(DocsSite.Fence fence, String at, List<String> problems) {
        String exit = fence.attributes().get("exit");
        if (exit == null) {
            problems.add(at + "the attribute exit=\"N\" is missing: the expected exit code");
            return -1;
        }
        try {
            return Integer.parseInt(exit);
        } catch (NumberFormatException e) {
            problems.add(at + "exit=\"" + exit + "\" is not an exit code");
            return -1;
        }
    }

    /** The first character of the command that a shell would treat as syntax, or null when there is none. */
    private static String shellSyntax(String command) {
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (SHELL_SYNTAX.indexOf(c) >= 0 || c == '#' && (i == 0 || command.charAt(i - 1) == ' ')) {
                return String.valueOf(c);
            }
        }
        return null;
    }

    /** "check", "cache update", "init" and so on; "" when the first argument is an option of the root command. */
    private static String name(List<String> arguments) {
        if (arguments.isEmpty() || arguments.getFirst().startsWith("-")) {
            return "";
        }
        if (arguments.getFirst().equals("cache") && arguments.size() > 1 && arguments.get(1).equals("update")) {
            return "cache update";
        }
        return arguments.getFirst();
    }

    private static boolean gives(List<String> arguments, String option) {
        return arguments.stream().anyMatch(a -> a.equals(option) || a.startsWith(option + "="));
    }

    /**
     * The arguments of check or diff with each file path passed through {@code path}: every positional file, the
     * file of {@code --config}, {@code --old} and {@code --new}, and the PATH of each {@code --output FORMAT=PATH}.
     * Which word is an option's value comes from the command model.
     */
    private static List<String> paths(String name, List<String> arguments, UnaryOperator<String> path) {
        CommandLine.Model.CommandSpec command =
                Main.commandLine(CliHarness.plain()).getSubcommands().get(name).getCommandSpec();
        List<String> mapped = new ArrayList<>(arguments);
        for (int i = 1; i < mapped.size(); i++) {
            String word = mapped.get(i);
            if (word.equals("-")) {
                continue;
            }
            if (!word.startsWith("-")) {
                mapped.set(i, path.apply(word));
                continue;
            }
            int eq = word.indexOf('=');
            String option = eq > 0 ? word.substring(0, eq) : word;
            if (eq > 0) {
                mapped.set(i, option + "=" + pathIn(option, word.substring(eq + 1), path));
            } else {
                CommandLine.Model.OptionSpec spec = command.findOption(option);
                if (spec != null && spec.arity().max() > 0 && !spec.typeInfo().isBoolean() && i + 1 < mapped.size()) {
                    i++;
                    mapped.set(i, pathIn(option, mapped.get(i), path));
                }
            }
        }
        return mapped;
    }

    private static String pathIn(String option, String value, UnaryOperator<String> path) {
        return switch (option) {
            case "--config", "--old", "--new" -> path.apply(value);
            case "--output" -> {
                int eq = value.indexOf('=');
                yield eq < 0 ? value : value.substring(0, eq + 1) + path.apply(value.substring(eq + 1));
            }
            default -> value;
        };
    }

    private static CliHarness.Run execute(Example example, Path runFolder) {
        if (example.sbom() != null) {
            TestResources.copyTo(SBOMS + example.sbom(), runFolder, "bom.json");
        }
        if (example.oldSbom() != null) {
            TestResources.copyTo(SBOMS + example.oldSbom(), runFolder, "old-bom.json");
        }
        StubHttpServer feeds = null;
        try (CliHarness harness = new CliHarness(runFolder)) {
            String[] arguments;
            if (example.help() || example.name().equals("schema")) {
                arguments = example.arguments().toArray(String[]::new);
            } else if (example.name().equals("check")) {
                feeds = feedStub(runFolder.resolve("bom.json"), example.noVulnerabilities());
                arguments = harness.checkArgs(paths("check", example.arguments(),
                        path -> runFolder.resolve(path).toString()).toArray(String[]::new));
                replaceValue(arguments, "--osv-url", feeds.baseUri().toString());
                replaceValue(arguments, "--eol-url", feeds.baseUri().resolve("/eol.json").toString());
            } else if (example.name().equals("cache update")) {
                feeds = feedStub(runFolder.resolve("bom.json"), example.noVulnerabilities());
                arguments = harness.cacheArgs(example.arguments().toArray(String[]::new));
                replaceValue(arguments, "--eol-url", feeds.baseUri().resolve("/eol.json").toString());
            } else if (example.name().equals("diff")) {
                arguments = paths("diff", example.arguments(), path -> runFolder.resolve(path).toString())
                        .toArray(String[]::new);
            } else if (example.name().equals("init")) {
                arguments = with(example.arguments(), "--repo-dir", runFolder.toString());
            } else {
                arguments = with(example.arguments(), "--cache-dir", harness.cacheDir().toString());
            }
            return harness.run(CliHarness.plain(), arguments);
        } finally {
            if (feeds != null) {
                feeds.close();
            }
        }
    }

    /** Sets the value after {@code option}, which CliHarness appended, to {@code value}. */
    private static void replaceValue(String[] arguments, String option, String value) {
        arguments[Arrays.asList(arguments).indexOf(option) + 1] = value;
    }

    private static String[] with(List<String> arguments, String option, String value) {
        List<String> all = new ArrayList<>(arguments);
        all.add(option);
        all.add(value);
        return all.toArray(String[]::new);
    }

    /**
     * The runner's stub for OSV and endoflife.date. OSV's client refuses a querybatch answer without exactly one result
     * per package URL it sent, so the answer has one per package, in the order sent: by default Log4Shell for
     * log4j-core, at any version, and nothing for any other package; with {@code osv="none"}, nothing for any.
     * endoflife.date answers with {@link #eolSample} of CliHarness's sample.
     */
    private static StubHttpServer feedStub(Path sbom, boolean noVulnerabilities) {
        StringJoiner results = new StringJoiner(",", "{\"results\":[", "]}");
        for (Purl purl : packages(sbom)) {
            boolean log4Shell = !noVulnerabilities && purl.withoutVersion().canonical().equals(LOG4J_CORE);
            results.add(log4Shell ? "{\"vulns\":[{\"id\":\"" + LOG4SHELL + "\"}]}" : "{}");
        }
        try {
            StubHttpServer server = StubHttpServer.start();
            server.on("POST", "/v1/querybatch", 200, results.toString());
            server.on("GET", "/v1/vulns/" + LOG4SHELL, 200, TestResources.text("/osv/" + LOG4SHELL + ".json"));
            server.on("GET", "/eol.json", 200, eolSample(TestResources.text(EOL_SAMPLE), EOL_SAMPLE_DATE));
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException("Could not start the feed stub", e);
        }
    }

    /**
     * The package URLs check sends to OSV for the SBOM, in its order: each component's package URL that names a
     * version, once, as {@code ReleaseCheck} collects them. None when there is no SBOM or it cannot be read; check
     * never asks OSV then.
     */
    private static List<Purl> packages(Path sbom) {
        if (!Files.isRegularFile(sbom)) {
            return List.of();
        }
        Set<Purl> purls = new LinkedHashSet<>();
        try {
            for (Component component : new SbomLoader().load(sbom).components()) {
                if (component.hasVersionedPurl()) {
                    purls.add(component.purl());
                }
            }
        } catch (RuntimeException e) {
            return List.of();
        }
        return List.copyOf(purls);
    }

    private static List<String> compare(DocsSite.Fence fence, Example example, CliHarness.Run run, Path runFolder) {
        String head = where(fence) + PROMPT + example.command() + "\n";
        String out = normalise(run.out(), runFolder);
        String err = normalise(run.err(), runFolder);
        if (run.exitCode() != example.exit()) {
            return List.of(head + "expected exit code " + example.exit() + ", got " + run.exitCode()
                    + block("standard output (normalised)", out) + block("standard error (normalised)", err) + "\n---");
        }
        String stream = example.standardError() ? "standard error" : "standard output";
        String actualText = example.standardError() ? err : out;
        List<String> actual = lines(actualText);
        String shownText = normalise(String.join("\n", example.shown()), runFolder);
        List<String> shown = lines(shownText);
        int firstLine = fence.line() + 2;
        if (example.excerpt()) {
            int a = 0;
            for (int s = 0; s < shown.size(); s++) {
                while (a < actual.size() && !actual.get(a).equals(shown.get(s))) {
                    a++;
                }
                if (a == actual.size()) {
                    return List.of(head + "line " + (firstLine + s) + ": \"" + shown.get(s) + "\" is not in the actual "
                            + stream + " after the lines shown before it"
                            + block("actual " + stream + " (normalised)", actualText) + "\n---");
                }
                a++;
            }
            return List.of();
        }
        if (shown.equals(actual)) {
            return List.of();
        }
        int d = 0;
        while (d < shown.size() && d < actual.size() && shown.get(d).equals(actual.get(d))) {
            d++;
        }
        return List.of(head + "the shown output is not the actual " + stream + "; first difference at line "
                + (firstLine + d) + ": shown " + quoted(shown, d) + ", actual " + quoted(actual, d)
                + block("shown (normalised)", shownText) + block("actual " + stream + " (normalised)", actualText)
                + "\n---");
    }

    private static List<String> lines(String normalised) {
        return normalised.isEmpty() ? List.of() : List.of(normalised.split("\n", -1));
    }

    private static String quoted(List<String> lines, int index) {
        return index < lines.size() ? "\"" + lines.get(index) + "\"" : "nothing";
    }

    private static String block(String title, String text) {
        return "\n--- " + title + "\n" + text;
    }

    /** The page from the repository root and the line of the opening fence, as "path:line: ". */
    private static String where(DocsSite.Fence fence) {
        return DocsCommandsTest.fromRoot(fence.file()) + ":" + fence.line() + ": ";
    }
}
