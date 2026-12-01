package com.witnyx.cli;

import java.nio.file.Path;

/** Where {@link CheckRun} gets the SBOM (Plan 5 interface 1). */
public sealed interface SbomSource {

    /** A path the operator names: read as given, links followed (Plan 3B ruling 2). */
    record Given(String path) implements SbomSource {
    }

    /**
     * No path: the first match in the repository folder (Plan 3B ruling 2). It is read only when its real path is a
     * regular file inside the repository (Plan 4A ruling 6), on its own thread, within the time budget.
     */
    record Discover() implements SbomSource {
    }

    /**
     * An SBOM already read, such as standard input. {@code label} names it in messages, for example
     * {@code standard input}; the report gives it no path (Plan 3B ruling 3).
     */
    record Bytes(byte[] bytes, String label) implements SbomSource {
    }

    /**
     * A file that must lie inside {@code root}, such as an MCP tool's {@code sbom} argument (Plan 5 ruling 12). It is
     * read the way a found SBOM is: only when its real path is a regular file inside the real path of {@code root},
     * opened without following a link in its last part, on its own thread, within the time budget. A link put in place
     * of the file after that check is refused; a parent folder swapped for a link is still followed, as
     * {@code docs/security-notes.md} records.
     */
    record InRepository(Path root, Path file) implements SbomSource {
    }
}
