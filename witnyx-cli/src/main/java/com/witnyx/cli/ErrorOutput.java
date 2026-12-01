package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.List;

/**
 * Every error the CLI prints (Plan 4A ruling 3). The commands, {@link ParseErrorHandler} and {@link Main}'s handler
 * all report through it, and it depends on no command class.
 *
 * <ul>
 *   <li>{@link #agentMode} decides agent mode when picocli has not parsed the arguments (Plan 3B ruling 19).</li>
 *   <li>{@link #fail} reports an error that stops a command. In agent mode the json targets get the error document
 *       before standard output does, as on the success path, so nothing that runs after the document can print a
 *       second one. A person gets the error and its hint first, then any note about a json target.</li>
 *   <li>In agent mode every line it prints on standard error starts with {@link #PREFIX}.</li>
 * </ul>
 *
 * <p>Public, with {@link #fail}, {@link #internal} and {@link #PREFIX}, because {@code mcp} lives in its own package
 * (Plan 5 ruling 1).
 */
public final class ErrorOutput {

    /** The start of every line on standard error in agent mode (Plan 3B ruling 5). */
    public static final String PREFIX = "witnyx: ";

    /** The hint of every WX-INTERNAL error (spec §14). */
    static final String ISSUES_HINT = "please report this at https://github.com/witnyx/witnyx/issues";

    private ErrorOutput() {
    }

    /**
     * Whether {@code command} runs in agent mode: it has an {@code --agent} option, and the caller detected from the
     * raw flag and the environment is an agent (Plan 3B ruling 5). Detection never hides the original error: if it
     * fails, the answer is no.
     */
    static boolean agentMode(CommandLine command, List<String> args, Environment environment) {
        if (command.getCommandSpec().findOption("--agent") == null) {
            return false;
        }
        try {
            return environment.caller(RawArgs.agentFlag(args)).isAgent();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Anything unexpected as WX-INTERNAL, without a stack trace (spec §14). */
    public static WitnyxException internal(Throwable cause) {
        return new WitnyxException(ErrorCode.INTERNAL, String.valueOf(cause), ISSUES_HINT, false, cause);
    }

    /**
     * Reports an error that stops {@code command} and returns its exit code, 2. In agent mode each json target gets
     * the error document, then standard output gets it and standard error one line. Otherwise standard error gets
     * the error and its hint, then each json target gets the error document.
     */
    public static int fail(WitnyxException error, CommandLine command, boolean agent, List<Path> jsonTargets) {
        PrintWriter err = command.getErr();
        if (agent) {
            writeErrorDocument(error, jsonTargets, err, true);
            printAgentError(error, command);
        } else {
            printHuman(error, err);
            writeErrorDocument(error, jsonTargets, err, false);
        }
        return 2;
    }

    /** Agent mode's error output: the error document on standard output, ASCII only, and one line on standard error. */
    static void printAgentError(WitnyxException error, CommandLine command) {
        PrintWriter out = command.getOut();
        out.print(JsonOutput.write(ErrorReport.of(error), true));
        out.flush();
        PrintWriter err = command.getErr();
        err.println(PREFIX + "error " + error.code().id() + ": " + TerminalText.safe(error.getMessage()));
        err.flush();
    }

    /** A person's error output on standard error: the error, then its hint when it has one. */
    static void printHuman(WitnyxException error, PrintWriter err) {
        err.println("error " + error.code().id() + ": " + TerminalText.safe(error.getMessage()));
        if (error.hint() != null) {
            err.println("hint: " + TerminalText.safe(error.hint()));
        }
        err.flush();
    }

    /**
     * Writes the error document to each json target (Plan 3A ruling 15). A target that cannot be written gets a note
     * on {@code err}, prefixed in agent mode; the others are still written, and the original error keeps deciding
     * the message and the exit code.
     */
    static void writeErrorDocument(WitnyxException error, List<Path> jsonTargets, PrintWriter err,
                                   boolean agent) {
        if (jsonTargets.isEmpty()) {
            return;
        }
        String document = new JsonReportWriter().write(ErrorReport.of(error));
        for (Path path : jsonTargets) {
            try {
                OutputTargets.write(path, document);
            } catch (WitnyxException writeError) {
                err.println((agent ? PREFIX : "") + "note: the error document was not written: "
                        + TerminalText.safe(writeError.getMessage()));
            }
        }
        err.flush();
    }
}
