package com.witnyx.cli;

import picocli.CommandLine.Command;

/**
 * {@code witnyx cache}: groups the cache commands. It is neither Runnable nor Callable, so picocli reports
 * "Missing required subcommand" (exit 2) when it is run without one.
 */
@Command(name = "cache", mixinStandardHelpOptions = true, description = "Manage the cache of public data.",
        subcommands = CacheUpdateCommand.class)
final class CacheCommand {
}
