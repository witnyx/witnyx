package com.witnyx.core.report;

/**
 * Outside text in Markdown (Plan 3A ruling 11). Strings from an SBOM, a feed, a config file, a repository or an
 * error message enter Markdown only through {@link #code}: a code span shows HTML and Markdown literally, and
 * GitHub does not notify {@code @} mentions inside it. A table cell then passes through {@link #cell}.
 */
public final class MarkdownText {

    /** The most characters of outside text one code span shows (Plan 4A ruling 12). */
    public static final int MAX_SPAN = 1000;
    /** What follows a span whose text was cut. */
    public static final String SHORTENED = " (shortened)";

    private MarkdownText() {
    }

    /**
     * {@code outside} as a code span. It first passes through {@link TerminalText#safe}, so it holds no line break
     * or control character. Safe text longer than {@link #MAX_SPAN} characters is cut there, and {@link #SHORTENED}
     * follows the span, so one huge value cannot push the rest of a pull-request comment past GitHub's limit (Plan 4A
     * ruling 12). The fence is one backtick longer than the longest run of backticks in the text. A space goes inside
     * each fence when the text starts or ends with a backtick, or when it starts and ends with a space and is not all
     * spaces: CommonMark strips one space from each side of such a span (Plan 3B ruling 11). A {@code |} is left as it
     * is; {@link #cell} escapes it inside a table. Null or empty text gives "".
     */
    public static String code(String outside) {
        if (outside == null || outside.isEmpty()) {
            return "";
        }
        String safe = TerminalText.safe(outside);
        boolean cut = safe.length() > MAX_SPAN;
        String text = cut ? cutAtMaxSpan(safe) : safe;
        int longest = 0;
        int run = 0;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '`') {
                run++;
                longest = Math.max(longest, run);
            } else {
                run = 0;
            }
        }
        String fence = "`".repeat(longest + 1);
        char first = text.charAt(0);
        char last = text.charAt(text.length() - 1);
        boolean backtickAtEdge = first == '`' || last == '`';
        boolean spacesAtBothEdges = first == ' ' && last == ' ' && !text.isBlank();
        String span = backtickAtEdge || spacesAtBothEdges ? fence + " " + text + " " + fence : fence + text + fence;
        return cut ? span + SHORTENED : span;
    }

    /**
     * {@code safe}, text that already passed through {@link TerminalText#safe} and is longer than {@link #MAX_SPAN},
     * cut to at most that many characters. The cut never splits a surrogate pair, nor a six-character escape of
     * TerminalText.safe (a backslash, "u" and four hex digits): an escape that would cross the cut is dropped whole.
     * TerminalText leaves a literal backslash as it is, so a backslash near the cut may be literal text; backing off to
     * it only shortens the text. Shared with {@link HtmlText}, so both formats cut outside text at the same place.
     */
    static String cutAtMaxSpan(String safe) {
        int end = MAX_SPAN;
        for (int p = MAX_SPAN - 5; p < MAX_SPAN; p++) {
            if (safe.charAt(p) == '\\' && (p + 1 == MAX_SPAN || safe.charAt(p + 1) == 'u')) {
                end = p;
                break;
            }
        }
        if (Character.isHighSurrogate(safe.charAt(end - 1))) {
            end--;
        }
        return safe.substring(0, end);
    }

    /**
     * Markdown made safe for one cell of a GitHub table: every {@code |} is escaped as {@code \|}, because GitHub
     * splits cells on it even inside code spans (Plan 3B ruling 11). Only outside text holds a {@code |}; the
     * writers' own cell text has none.
     */
    public static String cell(String markdown) {
        return markdown.replace("|", "\\|");
    }
}
