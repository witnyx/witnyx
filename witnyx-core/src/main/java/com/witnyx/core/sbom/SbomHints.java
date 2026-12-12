package com.witnyx.core.sbom;

/**
 * The hints for an SBOM that Witnyx cannot find in a repository, or finds there and does not read, in the words of
 * whoever asked for the check (issue #9). The command line takes a path, or - for standard input; an MCP tool takes
 * its sbom argument, where - would be a file name. {@link SbomDiscovery} and {@link SbomLoader} use
 * {@link #COMMAND_LINE} unless the caller gives its own.
 */
public interface SbomHints {

    /** The command line's: pass the path, or - for standard input. */
    SbomHints COMMAND_LINE = new SbomHints() {

        private static final String PASS = "Pass the SBOM's path, or - to read it from standard input.";

        @Override
        public String several() {
            return "Pass the path of the SBOM to check, or - to read it from standard input.";
        }

        @Override
        public String none() {
            return PASS;
        }

        @Override
        public String tooLarge(String limit) {
            return "Witnyx reads at most " + limit + " of an SBOM it finds itself. " + PASS;
        }

        @Override
        public String notRead() {
            return "A found SBOM is read only when it is a regular file inside the repository. " + PASS;
        }
    };

    /** Several SBOMs match one pattern: how to name the one to check. */
    String several();

    /** No SBOM matches: how to name one. {@link SbomDiscovery} adds {@link SbomLoader#GENERATE_HINT}. */
    String none();

    /** The SBOM is larger than {@code limit}, as the message words it, so it was not read. */
    String tooLarge(String limit);

    /** The SBOM is not a regular file inside the repository, or could not be read in time. */
    String notRead();
}
