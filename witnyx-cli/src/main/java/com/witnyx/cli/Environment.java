package com.witnyx.cli;

import com.witnyx.core.agent.CallerDetector;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.TextStyle;

import java.io.Console;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * What the CLI reads from its surroundings: environment variables, whether standard output is an interactive
 * terminal, the encoding of standard output, and standard input. Tests pass their own, so a developer's terminal
 * cannot change their results. Public, because {@code McpCommand} in {@code com.witnyx.cli.mcp} takes one (Plan
 * 5, interface 2).
 */
public record Environment(Map<String, String> variables, boolean interactive, String stdoutEncoding,
                          InputStream stdin) {

    public Environment {
        variables = Map.copyOf(variables);
        stdoutEncoding = stdoutEncoding == null ? "UTF-8" : stdoutEncoding;
        stdin = stdin == null ? InputStream.nullInputStream() : stdin;
    }

    /** An environment whose standard input is empty. */
    Environment(Map<String, String> variables, boolean interactive, String stdoutEncoding) {
        this(variables, interactive, stdoutEncoding, InputStream.nullInputStream());
    }

    static Environment system() {
        Console console = System.console();
        return new Environment(System.getenv(), console != null && console.isTerminal(),
                System.getProperty("stdout.encoding", "UTF-8"), System.in);
    }

    /**
     * Who runs the command (Plan 3B ruling 4). {@code agentFlag} is true for {@code --agent}, false for
     * {@code --no-agent} and null when neither was given; the variables decide the rest.
     */
    Caller caller(Boolean agentFlag) {
        return CallerDetector.bundled().detect(agentFlag, variables);
    }

    /**
     * The style of the text report on the terminal (Plan 3A ruling 9). ASCII when {@code --no-color} is given,
     * {@code NO_COLOR} is set to a non-empty value, or standard output is not UTF-8. Colour only on an
     * interactive terminal that gets Unicode.
     */
    TextStyle textStyle(boolean noColorFlag) {
        String noColor = variables.get("NO_COLOR");
        boolean ascii = noColorFlag || (noColor != null && !noColor.isEmpty()) || !isUtf8(stdoutEncoding);
        return new TextStyle(ascii, interactive && !ascii);
    }

    private static boolean isUtf8(String encoding) {
        try {
            return Charset.forName(encoding).equals(StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            // IllegalCharsetNameException and UnsupportedCharsetException: not something we can print Unicode to
            return false;
        }
    }
}
