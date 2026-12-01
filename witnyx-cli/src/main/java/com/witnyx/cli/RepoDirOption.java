package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import picocli.CommandLine.Option;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * {@code --repo-dir} for {@code check}, {@code init} and {@code mcp}: one description and one check (Plan 4A ruling
 * 3). Public, with {@link #directory()}, because {@code mcp} lives in its own package (Plan 5 ruling 1).
 */
public final class RepoDirOption {

    @Option(names = "--repo-dir", paramLabel = "DIR", defaultValue = ".",
            description = "The repository root (default: the current directory).")
    Path repoDir;

    /** The repository folder, after checking that it is a folder. */
    public Path directory() {
        if (!Files.isDirectory(repoDir)) {
            throw new WitnyxException(ErrorCode.CONFIG, "--repo-dir is not a directory: " + repoDir,
                    "Point --repo-dir at the repository root, or leave it out to use the current directory.", false);
        }
        return repoDir;
    }
}
