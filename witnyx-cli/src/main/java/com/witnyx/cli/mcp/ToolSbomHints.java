package com.witnyx.cli.mcp;

import com.witnyx.core.sbom.SbomHints;

/**
 * The hints an MCP tool gives for an SBOM it cannot find or will not read (issue #9). A tool names the SBOM in its
 * sbom argument, where - is a file name, not standard input, so no hint offers it.
 */
final class ToolSbomHints {

    private static final String IN_THE_ARGUMENT =
            " in the sbom argument, relative to the folder the server was started for.";

    static final SbomHints HINTS = new SbomHints() {
        @Override
        public String several() {
            return "Give the path of the SBOM to check" + IN_THE_ARGUMENT;
        }

        @Override
        public String none() {
            return "Give the SBOM's path" + IN_THE_ARGUMENT;
        }

        /** A tool cannot read a larger SBOM at all; the command line reads one from a path without a limit. */
        @Override
        public String tooLarge(String limit) {
            return "An MCP tool reads at most " + limit + " of an SBOM. witnyx check reads a larger one from its path "
                    + "on the command line.";
        }

        @Override
        public String notRead() {
            return "An MCP tool reads an SBOM only when it is a regular file inside the repository. Give the path of "
                    + "one in the sbom argument.";
        }
    };

    private ToolSbomHints() {
    }
}
