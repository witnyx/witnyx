package com.witnyx.cli;

import com.witnyx.core.feeds.FileCache;
import picocli.CommandLine.Option;

import java.nio.file.Path;

/**
 * {@code --cache-dir} for {@code check}, {@code cache update}, {@code version} and {@code mcp}: one description, and
 * one place that falls back to the platform's cache folder (Plan 4A ruling 3). Public, with {@link #cache()}, because
 * {@code mcp} lives in its own package (Plan 5 ruling 1).
 */
public final class CacheDirOption {

    @Option(names = "--cache-dir", paramLabel = "DIR",
            description = "Cache directory for public data (default: the platform's cache folder).")
    Path cacheDir;

    /** The cache in {@code --cache-dir}, or in the platform's cache folder when it is not given. */
    public FileCache cache() {
        return new FileCache(cacheDir != null ? cacheDir : FileCache.defaultDir());
    }
}
