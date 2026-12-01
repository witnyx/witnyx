package com.witnyx.core.report;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Makes outside text (SBOM fields, feed data, error messages) safe to print on a terminal or in a CI log.
 *
 * <p>Every code point that shows nothing or changes how text is shown is written as a visible six-character escape
 * (a backslash, {@code u} and four hex digits). The choice is by Unicode category (Plan 3B ruling 8): control (Cc),
 * format (Cf: the bidirectional controls, the zero-width characters, the soft hyphen, the invisible operators and
 * the tag characters), an unpaired surrogate (Cs), the line and paragraph separators (Zl, Zp), and every space
 * separator (Zs) other than the ASCII space. The tag block U+E0000 to U+E007F is escaped whole, with its
 * unassigned code points. A code point outside the Basic Multilingual Plane is written as its two UTF-16 units,
 * each escaped. Outside text can therefore never start a new line, move the cursor, change colours, reorder what is
 * shown, or hide characters. CI log commands are neutralised too: a GitHub Actions command ({@code ::name::}) at the
 * start of the text, and an Azure Pipelines logging command ({@code ##vso[}) anywhere in it. GitHub's runner trims
 * all Unicode whitespace before it looks for {@code ::}; since only ASCII spaces survive escaping, matching leading
 * ASCII spaces is enough.
 */
public final class TerminalText {

    private static final Pattern LEADING_GITHUB_COMMAND = Pattern.compile("^( *):(?=:)");
    private static final Pattern AZURE_LOGGING_COMMAND = Pattern.compile("(?i)#(?=#vso\\[)");
    /** The tag block. Only some of its code points are assigned (Cf); it is escaped whole. */
    private static final int FIRST_TAG = 0xE0000;
    private static final int LAST_TAG = 0xE007F;

    private TerminalText() {
    }

    /** Returns {@code text} made safe to print, or {@code null} for {@code null}. */
    public static String safe(String text) {
        if (text == null) {
            return null;
        }
        StringBuilder b = new StringBuilder(text.length());
        int i = 0;
        while (i < text.length()) {
            int codePoint = text.codePointAt(i);
            int units = Character.charCount(codePoint);
            if (isUnsafe(codePoint)) {
                for (int j = i; j < i + units; j++) {
                    b.append(escape(text.charAt(j)));
                }
            } else {
                b.append(text, i, i + units);
            }
            i += units;
        }
        String escaped = LEADING_GITHUB_COMMAND.matcher(b).replaceFirst("$1" + Matcher.quoteReplacement(escape(':')));
        return AZURE_LOGGING_COMMAND.matcher(escaped).replaceAll(Matcher.quoteReplacement(escape('#')));
    }

    /** Cc, Cf, Cs, Zl, Zp, Zs other than the ASCII space, and the tag block (Plan 3B ruling 8). */
    private static boolean isUnsafe(int codePoint) {
        return switch (Character.getType(codePoint)) {
            case Character.CONTROL, Character.FORMAT, Character.SURROGATE, Character.LINE_SEPARATOR,
                 Character.PARAGRAPH_SEPARATOR -> true;
            case Character.SPACE_SEPARATOR -> codePoint != ' ';
            default -> codePoint >= FIRST_TAG && codePoint <= LAST_TAG;
        };
    }

    /** The six-character escape of one UTF-16 unit: a backslash, "u" and four lower-case hex digits. */
    private static String escape(char unit) {
        return "\\" + String.format("u%04x", (int) unit);
    }
}
