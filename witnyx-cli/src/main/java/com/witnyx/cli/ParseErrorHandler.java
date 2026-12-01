package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine;
import picocli.CommandLine.IParameterExceptionHandler;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.UnmatchedArgumentException;

import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Handles the arguments picocli rejects (Plan 3B ruling 19): WX-CONFIG, exit code 2. {@link ErrorOutput} prints it.
 *
 * <ul>
 *   <li>For a command with {@code --output} ({@code check}), the error document goes to every
 *       {@code --output json=PATH} in the raw arguments. A value that OutputTargets refuses is skipped.</li>
 *   <li>For a command with an {@code --agent} option, in agent mode, the error document also goes to standard
 *       output, ASCII only, after the json targets, with one line on standard error (ruling 5).</li>
 *   <li>Otherwise picocli's message and usage hint go to standard error, as before. The message quotes the user's
 *       arguments, so it passes through {@link TerminalText#safe}.</li>
 * </ul>
 */
final class ParseErrorHandler implements IParameterExceptionHandler {

    private final Environment environment;

    ParseErrorHandler(Environment environment) {
        this.environment = environment;
    }

    @Override
    public int handleParseException(ParameterException ex, String[] args) {
        CommandLine command = ex.getCommandLine();
        List<String> raw = Arrays.asList(args);
        WitnyxException error = new WitnyxException(ErrorCode.CONFIG, ex.getMessage(),
                "Run " + command.getCommandSpec().qualifiedName() + " --help to see the options.", false, ex);
        List<Path> targets = command.getCommandSpec().findOption("--output") == null ? List.of()
                : jsonTargets(RawArgs.outputs(raw));
        PrintWriter err = command.getErr();
        if (ErrorOutput.agentMode(command, raw, environment)) {
            ErrorOutput.writeErrorDocument(error, targets, err, true);
            ErrorOutput.printAgentError(error, command);
        } else {
            // picocli's default output, with the message made safe for the terminal.
            err.println(command.getColorScheme().errorText(TerminalText.safe(ex.getMessage())));
            if (!UnmatchedArgumentException.printSuggestions(ex, err)) {
                command.usage(err, command.getColorScheme());
            }
            ErrorOutput.writeErrorDocument(error, targets, err, false);
        }
        err.flush();
        return 2;
    }

    /** The json files among the {@code --output} values. A value OutputTargets refuses is skipped (ruling 19). */
    static List<Path> jsonTargets(List<String> outputs) {
        List<Path> paths = new ArrayList<>();
        for (String output : outputs) {
            try {
                paths.addAll(OutputTargets.parse(List.of(output)).getOrDefault(OutputTargets.Format.JSON, List.of()));
            } catch (WitnyxException e) {
                // Skipped: the parse error is the one to report, and this value names no file to trust.
            }
        }
        return paths;
    }
}
