package com.witnyx.cli;

import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.TerminalText;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.vex.OpenVexExport;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

import java.io.PrintWriter;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * {@code witnyx vex export} (Plan X3, decisions 2 to 7): the approved "not affected" entries of the config that apply
 * to the SBOM, written to {@code --output} as an OpenVEX v0.2.0 document. Pending, expired and future entries are
 * left out, and so are entries for components the SBOM does not hold. OpenVEX needs at least one statement, so when
 * nothing applies no file is written and the exit code is still 0. {@code approvedBy} and {@code assessedBy} are
 * never exported; the note is, as the impact statement.
 */
@Command(name = "export", mixinStandardHelpOptions = true,
        description = "Write the approved \"not affected\" entries of .witnyx.yml that apply to the SBOM as an "
                + "OpenVEX document, to publish with the release.")
final class VexExportCommand implements Callable<Integer> {

    static final String NOTHING = "no approved entry applies to the SBOM";
    static final String REVIEW_ACTION = "Have a person review the pending entries in .witnyx.yml; approved entries "
            + "are exported the next time";

    private final Environment environment;

    /** The clock of the run; its date in UTC is "today" for the approval and expiry dates. */
    Clock clock = Clock.systemUTC();

    @Spec
    CommandSpec spec;

    @Option(names = "--author", required = true, paramLabel = "NAME",
            description = "Who issues the document: the person or organisation that speaks for the product, for "
                    + "example \"Example Corp PSIRT\". It is published.")
    String author;

    @Option(names = "--output", required = true, paramLabel = "FILE",
            description = "The OpenVEX file to write, for example vex.openvex.json. Nothing is written when no "
                    + "approved entry applies.")
    Path output;

    @Option(names = "--product", paramLabel = "PURL_OR_IRI",
            description = "The product the statements are about: a package URL or another absolute IRI (default: "
                    + "the package URL the SBOM gives the product).")
    String product;

    @Option(names = "--sbom", paramLabel = "SBOM", description = VexCommand.SBOM_DESCRIPTION)
    String sbom;

    @Option(names = "--config", paramLabel = "FILE",
            description = "Config file (default: .witnyx.yml in --repo-dir, when it exists).")
    Path configFile;

    @Mixin
    RepoDirOption repo = new RepoDirOption();

    @Option(names = "--agent", negatable = true,
            description = "Agent mode: print the summary as one JSON document (vex-v1.json) and short notes on "
                    + "standard error (default: detected from the environment).")
    Boolean agent;

    VexExportCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() {
        boolean agentMode = environment.caller(agent).isAgent();
        try {
            String who = author.strip();
            if (who.isEmpty()) {
                throw new WitnyxException(ErrorCode.CONFIG, "--author is empty.",
                        "Name the person or organisation that speaks for the product, for example --author "
                                + "\"Example Corp PSIRT\".", false);
            }
            Path repoDir = repo.directory();
            ConfigLoader loader = new ConfigLoader();
            WitnyxConfig config = configFile != null ? loader.load(configFile) : loader.loadFromRepository(repoDir);
            Sbom loaded = VexCommand.sbom(sbom, repoDir);
            String productIri = OpenVexExport.product(product, loaded);
            OpenVexExport.Result result = OpenVexExport.of(config.notAffected(), loaded, who, productIri,
                    clock.instant(), "witnyx " + WitnyxVersion.get());
            boolean written = result.document() != null;
            if (written) {
                OutputTargets.write(output, JsonOutput.write(result.document(), false));
            }
            List<String> nextActions = nextActions(result, written);
            if (agentMode) {
                printSummary(result, written, nextActions);
            } else {
                printLines(result, written, productIri, nextActions);
            }
            return 0;
        } catch (WitnyxException e) {
            return ErrorOutput.fail(e, spec.commandLine(), agentMode, List.of());
        }
    }

    private List<String> nextActions(OpenVexExport.Result result, boolean written) {
        List<String> actions = new ArrayList<>();
        if (written) {
            actions.add("Publish " + output + " with the release");
        }
        if (result.leftOut().stream().anyMatch(l -> l.reason().equals(OpenVexExport.PENDING))) {
            actions.add(REVIEW_ACTION);
        }
        return actions;
    }

    private void printSummary(OpenVexExport.Result result, boolean written, List<String> nextActions) {
        VexSummary.Document document = written ? new VexSummary.Document(result.document().id(),
                result.document().author(), result.document().statements().getFirst().products().getFirst().id())
                : null;
        List<VexSummary.Statement> statements = result.exported().stream()
                .map(e -> new VexSummary.Statement(e.id(), null, e.components(), e.justification(), e.note(), null,
                        null))
                .toList();
        List<VexSummary.Skipped> skipped = result.leftOut().stream()
                .map(l -> new VexSummary.Skipped(l.id(), l.component(), l.reason()))
                .toList();
        PrintWriter out = spec.commandLine().getOut();
        out.print(JsonOutput.write(new VexSummary(VexSummary.SCHEMA, "export", output.toString(), written, document,
                null, statements, skipped, nextActions), true));
        out.flush();
        if (!written) {
            PrintWriter err = spec.commandLine().getErr();
            err.println(ErrorOutput.PREFIX + "nothing was written; " + NOTHING);
            err.flush();
        }
    }

    private void printLines(OpenVexExport.Result result, boolean written, String productIri,
                            List<String> nextActions) {
        PrintWriter out = spec.commandLine().getOut();
        for (OpenVexExport.Exported e : result.exported()) {
            out.println(TerminalText.safe("exported " + e.id() + " for " + String.join(", ", e.components()) + ": "
                    + e.justification()));
        }
        for (OpenVexExport.LeftOut l : result.leftOut()) {
            out.println(TerminalText.safe("left out " + l.id() + " for " + l.component() + ": " + l.reason()));
        }
        if (written) {
            out.println(TerminalText.safe("wrote " + output + ": "
                    + VexCommand.count(result.exported().size(), "statement", "statements") + " about "
                    + productIri));
        } else {
            out.println("nothing written: " + NOTHING + ", and an OpenVEX document needs at least one statement");
        }
        for (String action : nextActions) {
            out.println(TerminalText.safe("next: " + action));
        }
        out.flush();
    }
}
