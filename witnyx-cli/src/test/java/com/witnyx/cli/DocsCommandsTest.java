package com.witnyx.cli;

import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.WitnyxConfig;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Every "witnyx ..." line in a fenced code block of AGENTS.md, the agent skill, the README, the upload contract
 * and the docs site's pages parses with the real command model (Plan 3B ruling 22; Plan D), so the documentation
 * cannot name a command or a flag that does not exist. A "$ " prompt before the command is allowed.
 * Surefire runs the CLI tests in witnyx-cli, so the repository root is "..", as SourceHygieneTest assumes for
 * core.
 */
class DocsCommandsTest {

    private static final Path ROOT = Path.of("..");
    private static final Path AGENTS = ROOT.resolve("AGENTS.md");
    private static final Path SKILL = ROOT.resolve("skills/witnyx-release-check/SKILL.md");
    private static final Path README = ROOT.resolve("README.md");
    private static final Path CONTRACT = ROOT.resolve("docs/upload-contract-v1.md");

    /** A placeholder such as {@code <sbom-file>}; it becomes a sample value before parsing. */
    private static final Pattern PLACEHOLDER = Pattern.compile("<[^<>\\s]+>");

    /** An option of upload whose value is not quoted: the next word does not start with a quote. */
    private static final Pattern UNQUOTED_VALUE =
            Pattern.compile("\\s--(api-url|sbom|report|env|event|commit|timeout|cache-dir)\\s+[^\"'\\s]");

    /** The law's three-letter abbreviation as a whole word, spelled in two parts so this file has no bare copy. */
    private static final Pattern BARE_ABBREVIATION = Pattern.compile("\\b" + "C" + "RA" + "\\b");

    /** The prompt a terminal block may show before a command; it is not part of the command. */
    static final String PROMPT = "$ ";

    /** A command of a site page and its line in the page. */
    record Command(int line, String text) {
    }

    /** The lines that start with "witnyx " inside fenced code blocks, indented or not, after an optional "$ ". */
    static List<String> commandLines(String markdown) {
        List<String> commands = new ArrayList<>();
        boolean fenced = false;
        for (String line : markdown.split("\\R")) {
            String trimmed = line.strip();
            if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
                fenced = !fenced;
            } else if (fenced && command(trimmed) != null) {
                commands.add(command(trimmed));
            }
        }
        return commands;
    }

    /** The command on a line: the line without indentation and without a "$ " prompt; null when it is no command. */
    static String command(String line) {
        String trimmed = line.strip();
        if (trimmed.startsWith(PROMPT)) {
            trimmed = trimmed.substring(PROMPT.length());
        }
        return trimmed.startsWith("witnyx ") ? trimmed : null;
    }

    /**
     * The commands of a fenced block of a site page. In a console block only the lines with a "$ " prompt are
     * commands, because the other lines are output; in any other block every line that {@link #command} accepts is.
     */
    static List<Command> commands(DocsSite.Fence fence) {
        List<Command> commands = new ArrayList<>();
        for (int i = 0; i < fence.lines().size(); i++) {
            String line = fence.lines().get(i);
            boolean output = "console".equals(fence.language()) && !line.strip().startsWith(PROMPT);
            if (!output && command(line) != null) {
                commands.add(new Command(fence.line() + 1 + i, command(line)));
            }
        }
        return commands;
    }

    /** The commands of every site page, by page. */
    private static Map<Path, List<Command>> siteCommands() {
        Map<Path, List<Command>> commands = new LinkedHashMap<>();
        for (Path page : DocsSite.pages()) {
            List<Command> found = new ArrayList<>();
            for (DocsSite.Fence fence : DocsSite.fences(page)) {
                found.addAll(commands(fence));
            }
            commands.put(page, found);
        }
        return commands;
    }

    /** Why picocli refuses the command; null when it parses. */
    static String refusal(String command) {
        try {
            Main.commandLine(CliHarness.plain()).parseArgs(arguments(command).toArray(String[]::new));
            return null;
        } catch (CommandLine.ParameterException e) {
            return e.getMessage();
        }
    }

    /** A docs file's path from the repository root, as failures name it: "docs/site/src/content/docs/....md". */
    static String fromRoot(Path file) {
        String path = file.normalize().toString().replace('\\', '/');
        return path.startsWith("../") ? path.substring(3) : path;
    }

    /**
     * The arguments after "witnyx": words split on spaces, quotes keeping spaces together, placeholders
     * replaced by "sample". A word starting with "#" (a comment), "|" (a pipe), "<" or ">" (a redirection) ends
     * the command.
     */
    static List<String> arguments(String commandLine) {
        String line = PLACEHOLDER.matcher(commandLine).replaceAll("sample");
        List<String> words = new ArrayList<>();
        StringBuilder word = null;
        char quote = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else {
                    word.append(c);
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
                word = word == null ? new StringBuilder() : word;
            } else if (c == ' ' || c == '\t') {
                if (word != null) {
                    words.add(word.toString());
                    word = null;
                }
            } else if (word == null && (c == '#' || c == '|' || c == '<' || c == '>')) {
                break;
            } else {
                word = word == null ? new StringBuilder() : word;
                word.append(c);
            }
        }
        if (word != null) {
            words.add(word.toString());
        }
        return words.subList(1, words.size());
    }

    private static String read(Path file) throws IOException {
        assertThat(file).isRegularFile();
        return Files.readString(file, StandardCharsets.UTF_8);
    }

    /** Each command that picocli refuses, with its message; empty when all parse. */
    private static List<String> refused(Path file) throws IOException {
        List<String> problems = new ArrayList<>();
        for (String command : commandLines(read(file))) {
            String refusal = refusal(command);
            if (refusal != null) {
                problems.add(file.getFileName() + ": " + command + " -> " + refusal);
            }
        }
        return problems;
    }

    @Test
    void everyDocumentedCommandParses() throws IOException {
        assertThat(refused(AGENTS)).isEmpty();
        assertThat(refused(SKILL)).isEmpty();
        assertThat(refused(README)).isEmpty();
        assertThat(refused(CONTRACT)).isEmpty();
    }

    @Test
    void theFilesDocumentCommandsAtAll() throws IOException {
        assertThat(commandLines(read(AGENTS))).hasSizeGreaterThanOrEqualTo(8);
        assertThat(commandLines(read(SKILL))).hasSizeGreaterThanOrEqualTo(2);
        assertThat(commandLines(read(README))).isNotEmpty();
        assertThat(commandLines(read(CONTRACT))).hasSizeGreaterThanOrEqualTo(4);
    }

    /**
     * Every documented upload quotes its option values (Plan U ruling 2). An unset variable then becomes an empty
     * value, which upload refuses with a warning and exit code 0, instead of a missing one, which picocli refuses with
     * exit code 2 and so blocks the deploy.
     */
    @Test
    void everyDocumentedUploadQuotesItsValues() throws IOException {
        List<String> uploads = new ArrayList<>();
        for (Path file : List.of(AGENTS, SKILL, README, CONTRACT)) {
            for (String command : commandLines(read(file))) {
                if (command.startsWith("witnyx upload ") && !command.contains(" --help")) {
                    uploads.add(command);
                }
            }
        }

        assertThat(uploads).hasSizeGreaterThanOrEqualTo(7);
        assertThat(uploads).noneMatch(command -> UNQUOTED_VALUE.matcher(command).find());
        assertThat(UNQUOTED_VALUE.matcher("witnyx upload --sbom bom.json --env \"$DEPLOY_ENV\"").find()).isTrue();
        assertThat(UNQUOTED_VALUE.matcher("witnyx upload --sbom \"bom.json\" --env $DEPLOY_ENV").find()).isTrue();
        assertThat(UNQUOTED_VALUE.matcher("witnyx upload --api-url https://x --sbom \"bom.json\"").find()).isTrue();
    }

    @Test
    void theExtractionFindsFencedCommandsAndDropsCommentsAndPlaceholders() {
        String markdown = "Run `witnyx check` here.\n\n```bash\n  witnyx check <sbom-file> --agent  # note\n"
                + "mvn -q verify\nwitnyx init --write | cat\n```\nwitnyx version\n";

        assertThat(commandLines(markdown))
                .containsExactly("witnyx check <sbom-file> --agent  # note", "witnyx init --write | cat");
        assertThat(arguments("witnyx check <sbom-file> --agent  # note"))
                .containsExactly("check", "sample", "--agent");
        assertThat(arguments("witnyx check - --agent < bom.json")).containsExactly("check", "-", "--agent");
        assertThat(arguments("witnyx check --product-name \"my app\" --output json=<file>"))
                .containsExactly("check", "--product-name", "my app", "--output", "json=sample");
    }

    @Test
    void anUnknownFlagWouldBeCaught() {
        assertThatThrownBy(() -> Main.commandLine(CliHarness.plain())
                .parseArgs(arguments("witnyx check --no-such-flag").toArray(String[]::new)))
                .isInstanceOf(CommandLine.ParameterException.class);
    }

    @Test
    void aPromptBeforeTheCommandIsStripped() {
        String markdown = "```console\n$ witnyx check --agent\n  $ witnyx version\n$ mvn -q verify\n```\n";

        assertThat(commandLines(markdown)).containsExactly("witnyx check --agent", "witnyx version");
        assertThat(command("$ witnyx init --write")).isEqualTo("witnyx init --write");
        assertThat(command("  witnyx init --write")).isEqualTo("witnyx init --write");
        assertThat(command("$ mvn -q verify")).isNull();
        assertThat(command("$witnyx version")).isNull();
        assertThat(arguments(command("$ witnyx check --agent"))).containsExactly("check", "--agent");
    }

    /**
     * In a console block the "$ " prompt marks the commands and the other lines are output: version prints
     * "witnyx 0.1.0-SNAPSHOT", which is not a command. In any other block every line that starts with
     * "witnyx ", after an optional prompt, is a command. The line is the page's.
     */
    @Test
    void aConsoleBlockHasCommandsOnlyOnItsPromptLines() {
        DocsSite.Fence console = new DocsSite.Fence(Path.of("page.mdx"), 10, "console", Map.of("exit", "0"),
                Set.of("run", "excerpt"), List.of("$ witnyx version", "witnyx 0.1.0-SNAPSHOT"));
        DocsSite.Fence bash = new DocsSite.Fence(Path.of("page.mdx"), 20, "bash", Map.of(), Set.of(),
                List.of("# set up the repository", "witnyx init --write", "$ witnyx check --agent"));

        assertThat(commands(console)).containsExactly(new Command(11, "witnyx version"));
        assertThat(commands(bash)).containsExactly(new Command(22, "witnyx init --write"),
                new Command(23, "witnyx check --agent"));
        assertThat(refusal("witnyx 0.1.0-SNAPSHOT")).isNotNull();
        assertThat(refusal("witnyx version")).isNull();
    }

    /** Every command in a fenced block of a site page parses, runnable or not (Plan D, "Runnable examples"). */
    @Test
    void everyCommandOnTheSiteParses() {
        List<String> problems = new ArrayList<>();
        siteCommands().forEach((page, commands) -> {
            for (Command command : commands) {
                String refusal = refusal(command.text());
                if (refusal != null) {
                    problems.add(fromRoot(page) + ":" + command.line() + ": " + command.text() + " -> " + refusal);
                }
            }
        });
        assertThat(problems).isEmpty();
    }

    /** Plan U ruling 2 holds on the site too: every upload command quotes its option values. */
    @Test
    void everyUploadOnTheSiteQuotesItsValues() {
        List<String> unquoted = new ArrayList<>();
        siteCommands().forEach((page, commands) -> {
            for (Command command : commands) {
                if (command.text().startsWith("witnyx upload ") && !command.text().contains(" --help")
                        && UNQUOTED_VALUE.matcher(command.text()).find()) {
                    unquoted.add(fromRoot(page) + ":" + command.line() + ": " + command.text());
                }
            }
        });
        assertThat(unquoted).isEmpty();
    }

    @Test
    void theAgentFilesNeverUseTheBareAbbreviation() throws IOException {
        assertThat(BARE_ABBREVIATION.matcher(read(AGENTS)).find()).as("AGENTS.md").isFalse();
        assertThat(BARE_ABBREVIATION.matcher(read(SKILL)).find()).as("SKILL.md").isFalse();
        assertThat(BARE_ABBREVIATION.matcher(read(CONTRACT)).find()).as("upload-contract-v1.md").isFalse();
    }

    @Test
    void theAgentFilesHaveNoInvisibleCharacters() throws IOException {
        for (Path file : List.of(AGENTS, SKILL, CONTRACT)) {
            assertThat(read(file).codePoints().filter(DocsCommandsTest::isInvisible)
                    .mapToObj(cp -> String.format("U+%04X", cp)).toList()).as(file.toString()).isEmpty();
        }
    }

    @Test
    void theSkillStartsWithItsFrontMatter() throws IOException {
        assertThat(read(SKILL)).startsWith("---\nname: witnyx-release-check\ndescription: ");
    }

    /** AGENTS.md quotes the four fixed notes of spec section 12.3; this keeps the quotes and the code in step. */
    @Test
    void agentsMdQuotesTheAgentNotesVerbatim() throws IOException {
        String agents = read(AGENTS);
        for (String note : AgentNotes.STANDARD) {
            assertThat(agents).as("AGENTS.md quotes: " + note).contains(note);
        }
    }

    /**
     * The full "not affected" entry that AGENTS.md shows for propose_not_affected loads with ConfigLoader, has every
     * field, and is still pending: approvedBy and approvedOn are empty (Plan 5 ruling 11).
     */
    @Test
    void agentsMdShowsAFullPendingNotAffectedEntryThatLoads() throws IOException {
        String agents = read(AGENTS);
        int start = agents.indexOf("```yaml\nnotAffected:\n");
        assertThat(start).as("a yaml block in AGENTS.md that starts with notAffected:").isNotNegative();
        String yaml = agents.substring(start + "```yaml\n".length(), agents.indexOf("```", start + 3));

        WitnyxConfig config = new ConfigLoader().parse("version: 1\n" + yaml, "AGENTS.md");

        assertThat(config.notAffected()).singleElement().satisfies(entry -> {
            assertThat(entry.approved()).isFalse();
            assertThat(entry.note()).isNotNull();
            assertThat(entry.assessedBy()).isNotNull();
        });
        assertThat(yaml).contains("\n    approvedBy:", "\n    approvedOn:");
    }

    /**
     * As SourceHygieneTest: control (except tab and line ends), format, separators, and spaces other than ' '.
     * DocsContentTest applies it to the docs site's files (Plan D ruling 7).
     */
    static boolean isInvisible(int cp) {
        int type = Character.getType(cp);
        return (type == Character.CONTROL && cp != '\t' && cp != '\n' && cp != '\r')
                || type == Character.FORMAT
                || type == Character.LINE_SEPARATOR
                || type == Character.PARAGRAPH_SEPARATOR
                || (type == Character.SPACE_SEPARATOR && cp != ' ');
    }
}
