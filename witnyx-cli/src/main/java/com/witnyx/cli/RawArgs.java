package com.witnyx.cli;

import java.util.ArrayList;
import java.util.List;

/**
 * Reads {@code --agent}, {@code --no-agent} and {@code --output} straight from the raw arguments, for the moments
 * when picocli has not parsed them: a parse error, or an exception outside a command (Plan 3B ruling 19). It reads
 * {@code --opt value} and {@code --opt=value} as picocli does, and stops at {@code --}, after which every argument
 * is a positional parameter.
 */
final class RawArgs {

    private static final String END_OF_OPTIONS = "--";
    private static final String AGENT = "--agent";
    private static final String NO_AGENT = "--no-agent";
    private static final String OUTPUT = "--output";

    private RawArgs() {
    }

    /**
     * {@code true} for {@code --agent}, {@code false} for {@code --no-agent}, null when neither is given. The last
     * one wins. {@code --agent=false} reads as false and {@code --no-agent=false} as true, as picocli reads them.
     */
    static Boolean agentFlag(List<String> args) {
        Boolean flag = null;
        for (String arg : args) {
            if (arg.equals(END_OF_OPTIONS)) {
                break;
            }
            Boolean value = agentValue(arg);
            if (value != null) {
                flag = value;
            }
        }
        return flag;
    }

    /** The values of {@code --output}, in order and unchecked. */
    static List<String> outputs(List<String> args) {
        List<String> values = new ArrayList<>();
        for (int i = 0; i < args.size(); i++) {
            String arg = args.get(i);
            if (arg.equals(END_OF_OPTIONS)) {
                break;
            }
            if (arg.equals(OUTPUT)) {
                if (i + 1 < args.size() && !args.get(i + 1).equals(END_OF_OPTIONS)) {
                    values.add(args.get(i + 1));
                    i++;
                }
            } else if (arg.startsWith(OUTPUT + "=")) {
                values.add(arg.substring(OUTPUT.length() + 1));
            }
        }
        return values;
    }

    /** What one argument says about agent mode; null when it says nothing. */
    private static Boolean agentValue(String arg) {
        if (arg.equals(AGENT)) {
            return true;
        }
        if (arg.equals(NO_AGENT)) {
            return false;
        }
        if (arg.startsWith(AGENT + "=")) {
            return bool(arg.substring(AGENT.length() + 1));
        }
        if (arg.startsWith(NO_AGENT + "=")) {
            Boolean value = bool(arg.substring(NO_AGENT.length() + 1));
            return value == null ? null : !value;
        }
        return null;
    }

    /** picocli's boolean values: true or false, in any letter case. Anything else is not a boolean. */
    private static Boolean bool(String text) {
        if (text.equalsIgnoreCase("true")) {
            return true;
        }
        if (text.equalsIgnoreCase("false")) {
            return false;
        }
        return null;
    }
}
