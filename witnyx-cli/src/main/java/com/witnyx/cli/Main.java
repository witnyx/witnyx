package com.witnyx.cli;

import com.witnyx.cli.mcp.McpCommand;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.IExecutionExceptionHandler;
import picocli.CommandLine.IFactory;
import picocli.CommandLine.IVersionProvider;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

import java.util.List;

@Command(
        name = "witnyx",
        mixinStandardHelpOptions = true,
        versionProvider = Main.VersionProvider.class,
        description = "Release security check for software sold in the EU.",
        subcommands = {CheckCommand.class, DiffCommand.class, UploadCommand.class, InitCommand.class, McpCommand.class,
                CacheCommand.class, VexCommand.class, SchemaCommand.class, VersionCommand.class})
public final class Main implements Runnable {

    @Spec
    CommandSpec spec;

    public static void main(String[] args) {
        int code;
        try {
            code = commandLine().execute(args);
        } catch (Throwable t) {
            System.err.println("error WX-INTERNAL: " + TerminalText.safe(String.valueOf(t)));
            System.err.println("hint: " + ErrorOutput.ISSUES_HINT);
            code = 2;
        }
        System.exit(code);
    }

    static CommandLine commandLine() {
        return commandLine(Environment.system());
    }

    /**
     * The command line. Every command class with a constructor that takes an {@link Environment} gets
     * {@code environment} (Plan 3A ruling 9). Rejected arguments go to {@link ParseErrorHandler} (Plan 3B ruling
     * 19), and anything a command throws to {@link #internalError(Environment)}.
     */
    static CommandLine commandLine(Environment environment) {
        IFactory defaults = CommandLine.defaultFactory();
        IFactory factory = new IFactory() {
            @Override
            public <K> K create(Class<K> type) throws Exception {
                try {
                    return type.getDeclaredConstructor(Environment.class).newInstance(environment);
                } catch (NoSuchMethodException e) {
                    return defaults.create(type);
                }
            }
        };
        CommandLine cmd = new CommandLine(new Main(), factory);
        cmd.setExpandAtFiles(false);
        cmd.setParameterExceptionHandler(new ParseErrorHandler(environment));
        cmd.setExecutionExceptionHandler(internalError(environment));
        HelpJson.install(cmd);
        giveSubcommandsTheVersion(cmd);
        return cmd;
    }

    /**
     * Every subcommand with {@code --version} prints what the root prints. picocli does not inherit the version
     * provider, and a command without one exits 0 and prints nothing.
     */
    private static void giveSubcommandsTheVersion(CommandLine cmd) {
        for (CommandLine sub : cmd.getSubcommands().values()) {
            sub.getCommandSpec().versionProvider(new VersionProvider());
            giveSubcommandsTheVersion(sub);
        }
    }

    /**
     * Anything a command throws is WX-INTERNAL, exit code 2, without a stack trace (spec §14). {@link ErrorOutput}
     * prints it: a command with {@code --agent}, in agent mode, gets the error document on standard output and one
     * line on standard error (Plan 3B ruling 5); otherwise the error and the hint go to standard error.
     */
    private static IExecutionExceptionHandler internalError(Environment environment) {
        return (ex, commandLine, parseResult) -> {
            List<String> args = parseResult == null ? List.of() : parseResult.originalArgs();
            return ErrorOutput.fail(ErrorOutput.internal(ex), commandLine,
                    ErrorOutput.agentMode(commandLine, args, environment), List.of());
        };
    }

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    static final class VersionProvider implements IVersionProvider {
        @Override
        public String[] getVersion() {
            return new String[] {"witnyx " + WitnyxVersion.get()};
        }
    }
}
