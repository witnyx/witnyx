package com.witnyx.core.report;

/**
 * How the text report is printed (Plan 3A ruling 9).
 *
 * @param ascii replace every {@code —}, {@code →}, {@code ·} and {@code …} in the output with ASCII, outside text
 *              included
 * @param color colour the status tags with ANSI codes; outside text is never coloured
 */
public record TextStyle(boolean ascii, boolean color) {

    /** Unicode punctuation, no colour: files, tests and non-interactive output. */
    public static final TextStyle PLAIN = new TextStyle(false, false);
}
