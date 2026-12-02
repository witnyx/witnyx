package com.witnyx.core.report;

import java.util.regex.Pattern;

/**
 * Outside text in the HTML report. Strings from an SBOM, a feed, a config file, a repository or an error message enter
 * HTML only through {@link #text}; the writer's own words pass through {@link #escape}. Links go only to our own docs
 * pages ({@link #docsUrl}) and to OSV ({@link #osvUrl}), and only when the address is made of characters that need no
 * escaping, so no outside text can open a link of its own.
 */
public final class HtmlText {

    private static final Pattern OSV_ID = Pattern.compile("[A-Za-z0-9._:-]{1,100}");
    private static final Pattern DOCS_PATH = Pattern.compile("(/[a-z0-9._-]+)*/?(#[a-z0-9-]+)?");

    private HtmlText() {
    }

    /**
     * {@code outside} for HTML text or an attribute value. It first passes through {@link TerminalText#safe}, so
     * control, bidi and invisible characters show as visible escapes, as in the other formats. Safe text longer than
     * {@link MarkdownText#MAX_SPAN} characters is cut where the Markdown writer cuts it, and
     * {@link MarkdownText#SHORTENED} follows. Then {@code &}, {@code <}, {@code >}, {@code "} and {@code '} become
     * entities. Null or empty text gives "".
     */
    public static String text(String outside) {
        if (outside == null || outside.isEmpty()) {
            return "";
        }
        String safe = TerminalText.safe(outside);
        if (safe.length() > MarkdownText.MAX_SPAN) {
            return escape(MarkdownText.cutAtMaxSpan(safe)) + MarkdownText.SHORTENED;
        }
        return escape(safe);
    }

    /**
     * The writer's own text with {@code &}, {@code <}, {@code >}, {@code "} and {@code '} as entities, never cut. Our
     * own words hold no control characters, so they skip {@link TerminalText#safe}. Null gives "".
     */
    public static String escape(String ours) {
        if (ours == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(ours.length() + 16);
        for (int i = 0; i < ours.length(); i++) {
            char c = ours.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    /**
     * The OSV page of {@code id}, or null when the id holds anything but letters, digits, {@code .}, {@code _},
     * {@code :} and {@code -}, or is longer than 100 characters. Such an id is safe in an {@code href} as it is.
     */
    public static String osvUrl(String id) {
        if (id == null || !OSV_ID.matcher(id).matches()) {
            return null;
        }
        return "https://osv.dev/vulnerability/" + id;
    }

    /**
     * {@code url} when it is a page of our own docs site ({@link DocsUrls#BASE}) whose path holds only lower-case
     * letters, digits, {@code /}, {@code .}, {@code _}, {@code -} and an optional {@code #anchor}; otherwise null.
     */
    public static String docsUrl(String url) {
        if (url == null || !url.startsWith(DocsUrls.BASE)) {
            return null;
        }
        return DOCS_PATH.matcher(url.substring(DocsUrls.BASE.length())).matches() ? url : null;
    }
}
