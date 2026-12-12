package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomDiscovery;
import com.witnyx.core.sbom.SbomHints;
import com.witnyx.core.sbom.SbomLoader;
import picocli.CommandLine.Command;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;

/**
 * {@code witnyx vex}: groups {@code export} and {@code import} (Plan X3, decision 1). It is neither Runnable nor
 * Callable, so picocli reports "Missing required subcommand" (exit 2) when it is run without one, as
 * {@code witnyx cache} does. Both commands work offline.
 */
@Command(name = "vex", mixinStandardHelpOptions = true,
        description = "Export approved \"not affected\" assessments as OpenVEX, or import a supplier's VEX "
                + "statements as entries pending human review.",
        subcommands = {VexExportCommand.class, VexImportCommand.class})
final class VexCommand {

    /** How long reading a found SBOM may take: {@code check}'s default time budget. */
    static final Duration SBOM_BUDGET = Duration.ofSeconds(120);

    static final String SBOM_DESCRIPTION = "Path to a CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON SBOM (default: "
            + "found in --repo-dir as witnyx check finds it).";

    /**
     * The SBOM: the path the operator gives, read as given (Plan 3B ruling 2), or else the one found in the
     * repository, read only when it is a regular file inside it (Plan 4A ruling 6), as {@code check} reads them.
     */
    static Sbom sbom(String given, Path repoDir) {
        SbomLoader loader = new SbomLoader();
        if (given != null) {
            Path path;
            try {
                path = Path.of(given);
            } catch (InvalidPathException e) {
                throw new WitnyxException(ErrorCode.SBOM_NOT_FOUND,
                        "Not a valid SBOM path: " + given + " (" + e.getReason() + ").",
                        "Pass the path of an SBOM file with --sbom.", false, e);
            }
            return loader.load(path);
        }
        Path found = SbomDiscovery.find(repoDir);
        return CheckRun.readInRepository(repoDir, found, SBOM_BUDGET, SbomHints.COMMAND_LINE,
                loader::loadFromRepository);
    }

    /** "1 statement", "2 statements". */
    static String count(int n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }
}
