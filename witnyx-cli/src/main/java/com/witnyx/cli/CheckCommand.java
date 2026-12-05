package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.HtmlReportWriter;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.MarkdownReportWriter;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.SarifReportWriter;
import com.witnyx.core.report.TerminalText;
import com.witnyx.core.report.TextReportWriter;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.PrintWriter;
import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@Command(name = "check", mixinStandardHelpOptions = true, description = "Run the release security check on an SBOM.")
final class CheckCommand implements Callable<Integer> {

    /** How messages and progress lines name the SBOM read with {@code -} (Plan 3B ruling 3). */
    private static final String STANDARD_INPUT = "standard input";

    private final Environment environment;

    /** Who runs the check. {@link #call()} decides it first; agent mode follows from it (Plan 3B ruling 5). */
    private Caller caller = Caller.unknown();

    /**
     * The clock of the run. Package-private only so a test can make the run throw an unexpected exception: no
     * command-line input reaches one, because every input error is a WitnyxException (Plan 3A ruling 15).
     */
    Clock clock = Clock.systemUTC();

    @Spec
    CommandSpec spec;

    @Parameters(index = "0", arity = "0..1", paramLabel = "SBOM",
            description = "Path to a CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON SBOM, or - to read it from standard "
                    + "input, which must arrive within the --timeout budget. Without it, the first match in --repo-dir of bom.json, bom.xml, *.cdx.json, *.cdx.xml, "
                    + "*.spdx.json, target/bom.json and build/reports/bom.json is checked.")
    String sbom;

    @Option(names = "--fail-on", paramLabel = "RULES",
            description = "When to fail the build, comma-separated: exploited, critical, high, eol, quality:<min %%> "
                    + "or none (default: failOn in .witnyx.yml, else exploited).")
    String failOn;

    @Mixin
    RepoDirOption repo = new RepoDirOption();

    @Option(names = "--config", paramLabel = "FILE",
            description = "Config file (default: .witnyx.yml in --repo-dir, when it exists).")
    Path configFile;

    @Option(names = "--security-txt-url", paramLabel = "URL",
            description = "Fetch security.txt from this https URL instead of reading .well-known/security.txt "
                    + "in --repo-dir (default: securityTxtUrl in .witnyx.yml).")
    URI securityTxtUrl;

    @Option(names = "--security-md-url", paramLabel = "URL",
            description = "Fetch SECURITY.md from this https URL when --repo-dir has none of its own in .github/, the "
                    + "root or docs/, for example the owner's default in its public .github repository.")
    URI securityMdUrl;

    @Option(names = "--output", paramLabel = "FORMAT=PATH",
            description = "Also write the report to a file. FORMAT is text, markdown, html, sarif or json, for "
                    + "example --output sarif=witnyx.sarif or --output html=report.html. Repeatable; a format may name several files. When the "
                    + "check cannot run, json files get the error document instead.")
    List<String> outputs = new ArrayList<>();

    @Option(names = "--product-name", paramLabel = "NAME",
            description = "Product name for the report (default: product.name in .witnyx.yml, else the SBOM's).")
    String productName;

    @Option(names = "--product-version", paramLabel = "VERSION",
            description = "Product version for the report (default: product.version in .witnyx.yml, else the SBOM's).")
    String productVersion;

    @Option(names = "--support-until", paramLabel = "MONTH",
            description = "When the product's support period ends, YYYY-MM or YYYY-MM-DD; the end-of-life check also "
                    + "reports each component whose end of life comes before it (default: product.supportUntil in "
                    + ".witnyx.yml).")
    String supportUntil;

    @Option(names = "--no-color",
            description = "Plain ASCII text without colours on the terminal (also when NO_COLOR is set).")
    boolean noColor;

    @Option(names = "--agent", negatable = true,
            description = "Agent mode: exactly one JSON document on standard output (the report, or the error "
                    + "document when the check cannot run) and short progress lines on standard error. On by "
                    + "default when the environment shows an AI coding agent; --no-agent turns it off.")
    Boolean agent;

    @Option(names = "--strict",
            description = "Exit with code 2 when the check is incomplete, unless a --fail-on rule triggered (exit "
                    + "code 1). The normal report is still written, with exitCode 2, not the error document. "
                    + "Offline runs are always incomplete, because OSV has no offline copy, so --offline --strict "
                    + "never exits 0.")
    boolean strict;

    @Option(names = "--offline",
            description = "Use cached data only; the live vulnerability lookup and the security.txt URL are skipped.")
    boolean offline;

    @Mixin
    TimeoutOption timeout = new TimeoutOption();

    @Mixin
    CacheDirOption cacheDir = new CacheDirOption();

    /** The four hidden test options: null when not given, loopback only when given (Plan 4A ruling 2). */
    @Option(names = "--osv-url", hidden = true)
    URI osvUrl;

    @Option(names = "--kev-url", hidden = true)
    URI kevUrl;

    @Option(names = "--euvd-url", hidden = true)
    URI euvdUrl;

    @Option(names = "--eol-url", hidden = true)
    URI eolUrl;

    CheckCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() {
        caller = environment.caller(agent); // first: every error below is reported in the caller's mode
        Map<OutputTargets.Format, List<Path>> targets;
        try {
            targets = OutputTargets.parse(outputs);
        } catch (WitnyxException e) {
            return fail(e, Map.of()); // --output itself is wrong: no error document either (ruling 15)
        }
        try {
            Duration budget = timeout.budget();
            Path repoDir = repo.directory();
            FeedUrls feeds = FeedUrls.of(osvUrl, kevUrl, euvdUrl, eolUrl);
            SbomSource source = "-".equals(sbom) ? new SbomSource.Bytes(readStandardInput(budget), STANDARD_INPUT)
                    : sbom == null ? new SbomSource.Discover() : new SbomSource.Given(sbom);
            CheckRun.Loaded input = CheckRun.load(new CheckRequest(source, repoDir, configFile, failOn,
                    securityTxtUrl, securityMdUrl, productName, productVersion, supportUntil, strict, offline, budget,
                    cacheDir.cacheDir, feeds, caller), this::announce);
            progress("checking " + (input.sbomName() == null ? STANDARD_INPUT : TerminalText.safe(input.sbomName()))
                    + " (" + components(input.componentCount()) + ")");
            Report report = input.run(clock);

            if (caller.isAgent()) {
                // The files first: when one cannot be written, standard output carries the error document instead
                // of the report, never both (spec §12.2).
                writeOutputs(report, targets);
                String json = JsonReportWriter.ascii().write(report);
                PrintWriter out = spec.commandLine().getOut();
                out.print(json);
                out.flush();
                progress("done: " + report.result().status() + ", exit code " + report.result().exitCode());
            } else {
                PrintWriter out = spec.commandLine().getOut();
                out.print(new TextReportWriter(environment.textStyle(noColor)).write(report));
                out.flush();
                writeOutputs(report, targets);
            }
            return report.result().exitCode();
        } catch (WitnyxException e) {
            return fail(e, targets);
        } catch (RuntimeException e) {
            // Anything unexpected is WX-INTERNAL, exit 2 (spec §14). The targets are parsed, so it writes the error
            // document like any other exit-2 error (ruling 15). Main's handler covers what is thrown before this.
            return fail(ErrorOutput.internal(e), targets);
        } catch (VirtualMachineError | LinkageError e) {
            // picocli wraps only Exception, so an OutOfMemoryError, StackOverflowError or ExceptionInInitializerError
            // would skip every handler and leave agent mode with no JSON document. Best effort: the JVM may be too
            // short of memory to write the document, in which case Main.main's last resort still runs.
            return fail(ErrorOutput.internal(e), targets);
        }
    }

    /**
     * Reports an error that stops the run (exit code 2) in the caller's mode, and writes the error document to every
     * json target (Plan 3A ruling 15; Plan 4A ruling 3).
     */
    private int fail(WitnyxException e, Map<OutputTargets.Format, List<Path>> targets) {
        return ErrorOutput.fail(e, spec.commandLine(), caller.isAgent(),
                targets.getOrDefault(OutputTargets.Format.JSON, List.of()));
    }

    /** A progress line on standard error, in agent mode only (Plan 3B ruling 5). */
    private void progress(String line) {
        if (caller.isAgent()) {
            PrintWriter err = spec.commandLine().getErr();
            err.println(ErrorOutput.PREFIX + line);
            err.flush();
        }
    }

    private static String components(int count) {
        return count == 1 ? "1 component" : count + " components";
    }

    /**
     * Renders each requested format once and writes it to each of its files (ruling 16). JSON goes last: when an
     * earlier file cannot be written, {@link #fail} writes the error document to the json targets, and no JSON
     * report has been written there yet for it to overwrite.
     */
    private static void writeOutputs(Report report, Map<OutputTargets.Format, List<Path>> targets) {
        List<OutputTargets.Format> formats = new ArrayList<>(targets.keySet());
        formats.sort(Comparator.comparing(format -> format == OutputTargets.Format.JSON)); // stable: false first
        for (OutputTargets.Format format : formats) {
            String content = switch (format) {
                case TEXT -> new TextReportWriter().write(report);
                case MARKDOWN -> new MarkdownReportWriter().write(report);
                case HTML -> new HtmlReportWriter().write(report);
                case SARIF -> new SarifReportWriter().write(report);
                case JSON -> new JsonReportWriter().write(report);
            };
            for (Path path : targets.get(format)) {
                OutputTargets.write(path, content);
            }
        }
    }

    /**
     * Names the SBOM that discovery found, before it is read, so the user sees which file was checked (Plan 3B ruling
     * 2). Printed in every mode.
     */
    private void announce(Path found) {
        PrintWriter err = spec.commandLine().getErr();
        err.println(ErrorOutput.PREFIX + "no SBOM given, using " + TerminalText.safe(found.toString()));
        err.flush();
    }

    /**
     * All of standard input, with no size cap: like a file path, it is operator input (Plan 3B ruling 3). The read
     * runs on its own daemon thread and waits at most {@code budget} (Plan 4A ruling 4), so an interactive terminal
     * or a producer that never finishes ends in WX-TIMEOUT, not in a run that never ends. A reader still blocked
     * after that cannot keep the JVM alive.
     */
    private byte[] readStandardInput(Duration budget) {
        FutureTask<byte[]> read = new FutureTask<>(environment.stdin()::readAllBytes);
        Thread.ofPlatform().daemon().name("witnyx-stdin").start(read);
        try {
            return read.get(budget.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            read.cancel(true);
            long seconds = budget.toSeconds();
            throw new WitnyxException(ErrorCode.TIMEOUT, "No SBOM arrived on standard input within "
                    + (seconds == 1 ? "1 second" : seconds + " seconds") + ".",
                    "Pipe a complete SBOM into witnyx check -, or pass its path instead of -.", false, e);
        } catch (InterruptedException e) {
            read.cancel(true);
            Thread.currentThread().interrupt();
            throw new WitnyxException(ErrorCode.SBOM_PARSE, "Could not read standard input: interrupted.",
                    "Pipe a complete SBOM into witnyx check -.", false, e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) {
                throw new WitnyxException(ErrorCode.SBOM_PARSE,
                        "Could not read standard input: " + io.getMessage(),
                        "Pipe a complete SBOM into witnyx check -.", false, io);
            }
            if (cause instanceof Error error) {
                throw error; // call() reports a VirtualMachineError, such as OutOfMemoryError, as WX-INTERNAL
            }
            throw (RuntimeException) cause; // nothing else checked is thrown; call() reports it as WX-INTERNAL
        }
    }
}
