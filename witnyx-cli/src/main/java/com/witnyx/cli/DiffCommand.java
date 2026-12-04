package com.witnyx.cli;

import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.diff.Diff;
import com.witnyx.core.diff.DiffFile;
import com.witnyx.core.diff.DiffJsonWriter;
import com.witnyx.core.diff.DiffMarkdownWriter;
import com.witnyx.core.diff.DiffSide;
import com.witnyx.core.diff.DiffTextWriter;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.stream.Collectors;

/**
 * {@code witnyx diff} (Plan X1): compares two SBOMs, two reports that {@code check} wrote, or both. It reads only
 * the files, so it needs no network, no cache and no timeout. It exits 0 whenever the files were compared, whatever
 * changed, and 2 when they could not be; never 1, which belongs to {@code check}'s failure rule.
 */
@Command(name = "diff", mixinStandardHelpOptions = true,
        description = "Compare two SBOMs, two reports that witnyx check wrote, or both: the components added, "
                + "removed and updated, licence changes, the findings new and gone, and the change in SBOM "
                + "quality. It reads only the files, with no network request, and exits 0 whatever changed.")
final class DiffCommand implements Callable<Integer> {

    private static final Set<OutputTargets.Format> FORMATS =
            EnumSet.of(OutputTargets.Format.TEXT, OutputTargets.Format.MARKDOWN, OutputTargets.Format.JSON);
    private static final String REFUSAL = "diff writes only text, markdown and json";
    private static final String USAGE_HINT = "Give the old file, then the new one: witnyx diff OLD NEW. For an SBOM "
            + "and a report on each side, use --old OLD-SBOM --old OLD-REPORT --new NEW-SBOM --new NEW-REPORT.";

    private final Environment environment;

    /** Who runs the diff. {@link #call()} decides it first; agent mode follows from it. */
    private Caller caller = Caller.unknown();

    @Spec
    CommandSpec spec;

    @Parameters(arity = "0..2", paramLabel = "FILE",
            description = "The old file, then the new one: each an SBOM (CycloneDX JSON or XML, SPDX 2.2/2.3 JSON) "
                    + "or a report that witnyx check wrote with --output json=FILE. Short for --old FILE --new FILE.")
    List<Path> files = new ArrayList<>();

    @Option(names = "--old", paramLabel = "FILE",
            description = "A file of the old side: an SBOM or a report. Give it twice for an SBOM and a report.")
    List<Path> oldFiles = new ArrayList<>();

    @Option(names = "--new", paramLabel = "FILE",
            description = "A file of the new side: an SBOM or a report. Give it twice for an SBOM and a report.")
    List<Path> newFiles = new ArrayList<>();

    @Option(names = "--output", paramLabel = "FORMAT=PATH",
            description = "Also write the diff to a file. FORMAT is text, markdown or json, for example --output "
                    + "markdown=diff.md for a pull-request comment. Repeatable; a format may name several files. "
                    + "When the files cannot be compared, json files get the error document instead.")
    List<String> outputs = new ArrayList<>();

    @Option(names = "--no-color",
            description = "Plain ASCII text on the terminal (also when NO_COLOR is set).")
    boolean noColor;

    @Option(names = "--agent", negatable = true,
            description = "Agent mode: exactly one JSON document on standard output (the diff, or the error "
                    + "document when the files cannot be compared) and short progress lines on standard error. On "
                    + "by default when the environment shows an AI coding agent; --no-agent turns it off.")
    Boolean agent;

    DiffCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() {
        caller = environment.caller(agent); // first: every error below is reported in the caller's mode
        Map<OutputTargets.Format, List<Path>> targets;
        try {
            targets = OutputTargets.parse(outputs, FORMATS, REFUSAL);
        } catch (WitnyxException e) {
            return fail(e, Map.of()); // --output itself is wrong: no error document either, as for check
        }
        try {
            List<Path> older = oldFiles;
            List<Path> newer = newFiles;
            if (!files.isEmpty()) {
                if (!oldFiles.isEmpty() || !newFiles.isEmpty()) {
                    throw usage("Give the two sides either as OLD NEW or with --old and --new, not both.");
                }
                if (files.size() < 2) {
                    throw usage("diff needs two sides: the old one and the new one.");
                }
                older = List.of(files.get(0));
                newer = List.of(files.get(1));
            } else if (oldFiles.isEmpty() && newFiles.isEmpty()) {
                throw usage("diff needs two sides: the old one and the new one.");
            } else if (newFiles.isEmpty()) {
                throw usage("diff needs --new too.");
            } else if (oldFiles.isEmpty()) {
                throw usage("diff needs --old too.");
            }
            progress("comparing " + names(older) + " with " + names(newer));
            Diff diff = Diff.compare(DiffSide.of(read(older), "--old"), DiffSide.of(read(newer), "--new"));
            PrintWriter out = spec.commandLine().getOut();
            if (caller.isAgent()) {
                // The files first: when one cannot be written, standard output carries the error document instead
                // of the diff, never both.
                writeOutputs(diff, targets);
                out.print(DiffJsonWriter.ascii().write(diff, WitnyxVersion.get()));
                out.flush();
                progress("done: " + (diff.changed() ? "changed" : "no changes") + ", exit code 0");
            } else {
                out.print(new DiffTextWriter(environment.textStyle(noColor)).write(diff));
                out.flush();
                writeOutputs(diff, targets);
            }
            return 0;
        } catch (WitnyxException e) {
            return fail(e, targets);
        } catch (RuntimeException | VirtualMachineError | LinkageError e) {
            // Anything unexpected is WX-INTERNAL, exit 2 (spec section 14), with the error document in agent mode.
            return fail(ErrorOutput.internal(e), targets);
        }
    }

    private static List<DiffFile> read(List<Path> paths) {
        return paths.stream().map(DiffFile::read).toList();
    }

    /**
     * Renders each requested format once and writes it to each of its files, JSON last, as {@code check} does: when an
     * earlier file cannot be written, the json targets get the error document and no diff was written there yet.
     */
    private static void writeOutputs(Diff diff, Map<OutputTargets.Format, List<Path>> targets) {
        List<OutputTargets.Format> formats = new ArrayList<>(targets.keySet());
        formats.sort(Comparator.comparing(format -> format == OutputTargets.Format.JSON));
        for (OutputTargets.Format format : formats) {
            String content = switch (format) {
                case TEXT -> new DiffTextWriter().write(diff);
                case MARKDOWN -> new DiffMarkdownWriter().write(diff);
                case JSON -> new DiffJsonWriter().write(diff, WitnyxVersion.get());
                case HTML, SARIF -> throw new IllegalStateException(format + " is refused when parsed");
            };
            for (Path path : targets.get(format)) {
                OutputTargets.write(path, content);
            }
        }
    }

    private int fail(WitnyxException e, Map<OutputTargets.Format, List<Path>> targets) {
        return ErrorOutput.fail(e, spec.commandLine(), caller.isAgent(),
                targets.getOrDefault(OutputTargets.Format.JSON, List.of()));
    }

    /** A progress line on standard error, in agent mode only. */
    private void progress(String line) {
        if (caller.isAgent()) {
            PrintWriter err = spec.commandLine().getErr();
            err.println(ErrorOutput.PREFIX + line);
            err.flush();
        }
    }

    private static String names(List<Path> paths) {
        return paths.stream().map(p -> TerminalText.safe(p.toString())).collect(Collectors.joining(" and "));
    }

    private static WitnyxException usage(String message) {
        return new WitnyxException(ErrorCode.CONFIG, message, USAGE_HINT, false);
    }
}
