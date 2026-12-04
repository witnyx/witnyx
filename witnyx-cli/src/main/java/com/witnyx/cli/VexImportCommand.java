package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.report.TerminalText;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.vex.VexDocument;
import com.witnyx.core.vex.VexImport;
import com.witnyx.core.vex.VexReader;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * {@code witnyx vex import} (Plan X3, decisions 8 to 15): the {@code not_affected} statements of a supplier's OpenVEX
 * or CycloneDX VEX document about components in the SBOM, as entries pending human review. It shows them, and with
 * {@code --write} adds them to .witnyx.yml in {@code --repo-dir}, for people and agents alike, since it changes a
 * file the owner keeps. It never approves an entry: approvedBy and approvedOn stay empty for a person. The file is
 * edited as text, so comments stay, and replaced atomically, never through a link, as {@code propose_not_affected}
 * does.
 */
@Command(name = "import", mixinStandardHelpOptions = true,
        description = "Show the not_affected statements of a supplier's OpenVEX or CycloneDX VEX document about "
                + "components in the SBOM, and with --write add them to .witnyx.yml as entries pending human "
                + "review. Nothing is approved.")
final class VexImportCommand implements Callable<Integer> {

    static final String PREVIEW = "without --write import only shows what it would add";
    static final String NOTHING = "no statement can become an entry";
    static final String APPROVE_ACTION = "Have a person check each new entry in .witnyx.yml against how the product "
            + "uses the component, then fill in approvedBy and approvedOn to approve it";
    private static final String VEX_HINT = "Pass an OpenVEX document, or a CycloneDX BOM in JSON with a "
            + "vulnerabilities list.";
    private static final String EXPIRES_HINT = "Use a date written YYYY-MM-DD, after today and at most 12 months "
            + "away; a person reviews the assessment again when it expires.";
    private static final String FILE_HINT = "Make .witnyx.yml a regular UTF-8 file of at most 256 KiB directly in "
            + "the repository folder, then run witnyx vex import again.";

    private final Environment environment;

    /** The clock of the run; its date in UTC is "today" for --expires. */
    Clock clock = Clock.systemUTC();

    @Spec
    CommandSpec spec;

    @Parameters(index = "0", paramLabel = "VEX",
            description = "The supplier's VEX document: OpenVEX, or a CycloneDX BOM in JSON with a vulnerabilities "
                    + "list.")
    Path vex;

    @Option(names = "--sbom", paramLabel = "SBOM", description = VexCommand.SBOM_DESCRIPTION)
    String sbom;

    @Option(names = "--expires", paramLabel = "DATE",
            description = "When the new entries must be reviewed again: a date written YYYY-MM-DD, after today and "
                    + "at most 12 months away (default: 12 months from today).")
    String expires;

    @Option(names = "--write",
            description = "Add the entries to .witnyx.yml in --repo-dir; without it, import only shows what it would "
                    + "add.")
    boolean write;

    @Mixin
    RepoDirOption repo = new RepoDirOption();

    @Option(names = "--agent", negatable = true,
            description = "Agent mode: print the summary as one JSON document (vex-v1.json) and short notes on "
                    + "standard error (default: detected from the environment).")
    Boolean agent;

    VexImportCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() {
        boolean agentMode = environment.caller(agent).isAgent();
        try {
            Path repoDir = repo.directory();
            Path root = realPath(repoDir);
            LocalDate expiry = expiry(LocalDate.now(clock));
            VexDocument document = VexReader.read(read(vex), vex.toString());
            Sbom loaded = VexCommand.sbom(sbom, repoDir);
            Path file = root.resolve(ConfigLoader.DEFAULT_FILE);
            String current = NotAffectedFile.read(root, file,
                    message -> new WitnyxException(ErrorCode.CONFIG, message, FILE_HINT, false));
            List<NotAffectedEntry> existing = current == null ? List.of()
                    : new ConfigLoader().parse(current, ConfigLoader.DEFAULT_FILE).notAffected();
            Path name = vex.getFileName();
            VexImport.Plan plan = VexImport.plan(document, name == null ? vex.toString() : name.toString(), loaded,
                    existing, expiry);
            boolean written = write && !plan.entries().isEmpty();
            if (written) {
                write(root, file, current, plan.entries());
            }
            Path shown = repoDir.resolve(ConfigLoader.DEFAULT_FILE).normalize();
            List<String> nextActions = nextActions(plan, written, agentMode);
            if (agentMode) {
                printSummary(document, plan, written, shown, nextActions);
            } else {
                printLines(plan, written, shown, nextActions);
            }
            return 0;
        } catch (WitnyxException e) {
            return ErrorOutput.fail(e, spec.commandLine(), agentMode, List.of());
        }
    }

    /**
     * Adds every entry to the text, then replaces the file once. A refusal, from the editor or the write, holds all
     * the entries as YAML, for a person to paste.
     */
    private static void write(Path root, Path file, String current, List<NotAffectedEntry> entries) {
        String yaml = entries.stream().map(NotAffectedEditor::yaml).collect(Collectors.joining());
        Function<String, WitnyxException> refusal = message -> NotAffectedEditor.refusal(message, yaml,
                entries.size());
        String text = current;
        for (NotAffectedEntry entry : entries) {
            try {
                text = NotAffectedEditor.propose(text, entry).newText();
            } catch (WitnyxException e) {
                throw refusal.apply(e.getMessage());
            }
        }
        NotAffectedFile.write(root, file, text, refusal);
    }

    /** The VEX file the operator names, read whole, as an SBOM named by path is (decision 18). */
    private static byte[] read(Path vex) {
        if (!Files.exists(vex)) {
            throw new WitnyxException(ErrorCode.CONFIG, vex + " does not exist.", VEX_HINT, false);
        }
        if (!Files.isRegularFile(vex)) {
            throw new WitnyxException(ErrorCode.CONFIG, vex + " is not a regular file.", VEX_HINT, false);
        }
        try {
            return Files.readAllBytes(vex);
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG, "Could not read " + vex + ": " + e.getMessage() + ".",
                    "Check that the file is readable.", false, e);
        }
    }

    /** --expires, or 12 months from today: after today and at most 12 months away, as propose_not_affected rules. */
    private LocalDate expiry(LocalDate today) {
        LocalDate latest = today.plusMonths(12);
        if (expires == null) {
            return latest;
        }
        LocalDate date;
        try {
            date = LocalDate.parse(expires.strip());
        } catch (DateTimeParseException e) {
            throw new WitnyxException(ErrorCode.CONFIG, "--expires '" + expires + "' is not a date (use YYYY-MM-DD).",
                    EXPIRES_HINT, false, e);
        }
        if (!date.isAfter(today)) {
            throw new WitnyxException(ErrorCode.CONFIG, "--expires must be after today (" + today + ").",
                    EXPIRES_HINT, false);
        }
        if (date.isAfter(latest)) {
            throw new WitnyxException(ErrorCode.CONFIG,
                    "--expires must be at most 12 months away (" + latest + " at the latest).", EXPIRES_HINT, false);
        }
        return date;
    }

    private static Path realPath(Path repoDir) {
        try {
            return repoDir.toRealPath();
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG, "Could not read --repo-dir " + repoDir + ": "
                    + e.getMessage(), "Check that the folder exists and is readable.", false, e);
        }
    }

    private static List<String> nextActions(VexImport.Plan plan, boolean written, boolean agentMode) {
        List<String> actions = new ArrayList<>();
        int count = plan.entries().size();
        if (written) {
            actions.add(APPROVE_ACTION);
        } else if (count > 0) {
            String entries = VexCommand.count(count, "pending entry", "pending entries");
            actions.add(agentMode
                    ? "Ask the user before adding " + entries + " to .witnyx.yml; with their agreement, run witnyx "
                            + "vex import again with --write"
                    : "Run witnyx vex import again with --write to add " + entries + " to .witnyx.yml");
        }
        return actions;
    }

    private void printSummary(VexDocument document, VexImport.Plan plan, boolean written, Path file,
                              List<String> nextActions) {
        List<VexSummary.Statement> statements = plan.entries().stream()
                .map(e -> new VexSummary.Statement(e.id(), e.component().canonical(), null, e.justification(),
                        e.note(), e.assessedBy(), e.expires().toString()))
                .toList();
        List<VexSummary.Skipped> skipped = plan.skipped().stream()
                .map(s -> new VexSummary.Skipped(s.id(), s.component(), s.reason()))
                .toList();
        VexSummary.Source source = new VexSummary.Source(vex.toString(), document.format().id(), document.id(),
                document.author());
        PrintWriter out = spec.commandLine().getOut();
        out.print(JsonOutput.write(new VexSummary(VexSummary.SCHEMA, "import", file.toString(), written, null, source,
                statements, skipped, nextActions), true));
        out.flush();
        if (!written) {
            PrintWriter err = spec.commandLine().getErr();
            err.println(ErrorOutput.PREFIX + "nothing was written; "
                    + (plan.entries().isEmpty() ? NOTHING : PREVIEW));
            err.flush();
        }
    }

    private void printLines(VexImport.Plan plan, boolean written, Path file, List<String> nextActions) {
        PrintWriter out = spec.commandLine().getOut();
        String verb = written ? "added " : "would add ";
        for (NotAffectedEntry e : plan.entries()) {
            out.println(TerminalText.safe(verb + e.id() + " for " + e.component().canonical() + ": "
                    + e.justification() + ", assessed by " + e.assessedBy() + ", expires " + e.expires()));
        }
        for (VexImport.Skipped s : plan.skipped()) {
            out.println(TerminalText.safe("skipped " + (s.id() == null ? "a statement" : s.id())
                    + (s.component() == null ? "" : " for " + s.component()) + ": " + s.reason()));
        }
        if (written) {
            out.println(TerminalText.safe("wrote " + file + ": "
                    + VexCommand.count(plan.entries().size(), "pending entry", "pending entries") + " added"));
        } else if (plan.entries().isEmpty()) {
            out.println("nothing written: " + NOTHING);
        } else {
            out.println("nothing written: without --write, witnyx vex import only shows what it would add");
        }
        for (String action : nextActions) {
            out.println(TerminalText.safe("next: " + action));
        }
        out.flush();
    }
}
