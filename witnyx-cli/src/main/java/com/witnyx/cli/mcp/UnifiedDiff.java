package com.witnyx.cli.mcp;

import java.util.ArrayList;
import java.util.List;

/**
 * A small unified diff of two texts, as {@code propose_not_affected} returns it (spec §12.5). It finds the lines the
 * two texts share at the start and at the end, and shows what lies between as one hunk, with up to three lines of
 * context on each side. That is the smallest diff for the one insertion the tool makes, and it is deterministic.
 * Each line keeps its own line break, so a file with CRLF line breaks shows them; a last line without a line break
 * is followed by the usual "No newline at end of file" marker.
 */
final class UnifiedDiff {

    private static final int CONTEXT = 3;

    private UnifiedDiff() {
    }

    /**
     * The diff from {@code oldText} to {@code newText}, or an empty string when they are equal.
     *
     * @param oldText  the old text; null when the file did not exist, which the header shows as {@code /dev/null}
     * @param fileName the file's name in the {@code a/} and {@code b/} headers
     */
    static String of(String oldText, String newText, String fileName) {
        List<String> a = lines(oldText == null ? "" : oldText);
        List<String> b = lines(newText);
        int prefix = 0;
        while (prefix < a.size() && prefix < b.size() && a.get(prefix).equals(b.get(prefix))) {
            prefix++;
        }
        if (prefix == a.size() && prefix == b.size()) {
            return "";
        }
        int suffix = 0;
        while (suffix < a.size() - prefix && suffix < b.size() - prefix
                && a.get(a.size() - 1 - suffix).equals(b.get(b.size() - 1 - suffix))) {
            suffix++;
        }
        int from = Math.max(0, prefix - CONTEXT);
        int oldEnd = a.size() - suffix;
        int newEnd = b.size() - suffix;
        int after = Math.min(CONTEXT, suffix);
        int oldCount = oldEnd + after - from;
        int newCount = newEnd + after - from;

        StringBuilder diff = new StringBuilder();
        diff.append(oldText == null ? "--- /dev/null" : "--- a/" + fileName).append('\n');
        diff.append("+++ b/").append(fileName).append('\n');
        diff.append("@@ -").append(range(from, oldCount)).append(" +").append(range(from, newCount)).append(" @@\n");
        append(diff, ' ', a.subList(from, prefix));
        append(diff, '-', a.subList(prefix, oldEnd));
        append(diff, '+', b.subList(prefix, newEnd));
        append(diff, ' ', a.subList(oldEnd, oldEnd + after));
        return diff.toString();
    }

    /** A hunk range: the first line, counted from 1, and the number of lines; an empty range names the line before. */
    private static String range(int from, int count) {
        return (count == 0 ? from : from + 1) + "," + count;
    }

    private static void append(StringBuilder diff, char marker, List<String> lines) {
        for (String line : lines) {
            diff.append(marker).append(line);
            if (!line.endsWith("\n")) {
                diff.append("\n\\ No newline at end of file\n");
            }
        }
    }

    /** The lines of {@code text}, each with its line break; only the last one may have none. */
    private static List<String> lines(String text) {
        List<String> lines = new ArrayList<>();
        int start = 0;
        while (start < text.length()) {
            int lineFeed = text.indexOf('\n', start);
            int next = lineFeed < 0 ? text.length() : lineFeed + 1;
            lines.add(text.substring(start, next));
            start = next;
        }
        return lines;
    }
}
