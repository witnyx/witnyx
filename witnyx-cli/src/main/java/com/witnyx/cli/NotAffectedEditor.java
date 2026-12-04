package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.policy.WitnyxConfig;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Adds one pending "not affected" entry to the text of .witnyx.yml (Plan 5 ruling 9). It edits the text, because
 * Jackson would drop the owner's comments and layout:
 * <ul>
 *   <li>no file: a new one with {@code version: 1} and a {@code notAffected:} list;</li>
 *   <li>a top-level block list: the entry goes after the list's last item, at the list's indentation;</li>
 *   <li>no {@code notAffected} key: a {@code notAffected:} block at the end;</li>
 *   <li>anything else (a flow list such as {@code []}, an anchor, an alias, a value that is not a list): refused.</li>
 * </ul>
 * A {@code notAffected:} key with nothing under it counts as an empty block list. Every result is loaded with
 * {@link ConfigLoader} and must be the old configuration plus the new entry, and nothing else. Every refusal is
 * WX-CONFIG, and its hint holds the entry as YAML for a person to paste.
 *
 * <p>Public, because the MCP tool {@code propose_not_affected} in {@code com.witnyx.cli.mcp} uses it as
 * {@code witnyx vex import} does (Plan X3).
 */
public final class NotAffectedEditor {

    /** The new text of the file, and the entry as YAML: a list item starting at column 0. */
    public record Edit(String newText, String entryYaml) {
    }

    /** ConfigLoader reads at most this much of .witnyx.yml; a longer file would never load again. */
    public static final int MAX_BYTES = 256 * 1024;

    private static final String FILE = ConfigLoader.DEFAULT_FILE;
    private static final Pattern KEY = Pattern.compile("notAffected[ \t]*:(.*)");
    /** Plain scalars YAML would read as a boolean or null; they are quoted. */
    private static final Set<String> RESERVED = Set.of("true", "false", "yes", "no", "on", "off", "y", "n", "null");
    private static final String PLAIN_SYMBOLS = "._-/@+%()<>=_";

    private NotAffectedEditor() {
    }

    /**
     * The new text with {@code entry} added, verified with {@link ConfigLoader}.
     *
     * @param currentTextOrNull the file's text, or null when there is no file
     * @param entry             a pending entry: no approvedBy and no approvedOn
     * @throws WitnyxException WX-CONFIG when the file does not load, already has the entry, or has a layout the
     *                              editor does not change; the hint holds the entry's YAML
     */
    public static Edit propose(String currentTextOrNull, NotAffectedEntry entry) {
        if (entry.approvedBy() != null || entry.approvedOn() != null) {
            throw new IllegalArgumentException("The editor writes pending entries only; a person approves them.");
        }
        String entryYaml = item(entry, "", "\n");
        if (currentTextOrNull == null) {
            String text = "version: 1\nnotAffected:\n" + item(entry, "  ", "\n");
            return verified(WitnyxConfig.EMPTY, text, entry, entryYaml);
        }
        WitnyxConfig before;
        try {
            before = new ConfigLoader().parse(currentTextOrNull, FILE);
        } catch (WitnyxException e) {
            throw refusal(FILE + " does not load, so nothing was written: " + e.getMessage(), entryYaml);
        }
        for (NotAffectedEntry existing : before.notAffected()) {
            if (existing.id().equalsIgnoreCase(entry.id())
                    && existing.component().canonical().equals(entry.component().canonical())) {
                throw refusal(FILE + " already has a notAffected entry for " + entry.id() + " and "
                        + entry.component().canonical() + ", so nothing was written.", entryYaml);
            }
        }
        return verified(before, insert(currentTextOrNull, entry, entryYaml), entry, entryYaml);
    }

    /** The entry as a YAML list item at column 0, as a refusal's hint shows it. */
    public static String yaml(NotAffectedEntry entry) {
        return item(entry, "", "\n");
    }

    /** WX-CONFIG with {@code message}, and a hint that holds the entry's YAML for a person to paste. */
    public static WitnyxException refusal(String message, String entryYaml) {
        return refusal(message, entryYaml, 1);
    }

    /**
     * WX-CONFIG with {@code message}, and a hint that holds {@code count} entries as YAML ({@code entriesYaml}) for
     * a person to paste.
     */
    public static WitnyxException refusal(String message, String entriesYaml, int count) {
        String these = count == 1 ? "this entry" : "these entries";
        return new WitnyxException(ErrorCode.CONFIG, message,
                "Paste " + these + " into the notAffected list of " + FILE + " by hand. Leave approvedBy and "
                        + "approvedOn empty: a person fills them in when approving "
                        + (count == 1 ? "the entry" : "each entry") + ".\n" + entriesYaml,
                false);
    }

    /**
     * The entry as YAML lines, each ending with {@code newline}. The fields follow the init template's order, and
     * approvedBy and approvedOn are always written empty, for the person who approves the entry.
     */
    private static String item(NotAffectedEntry entry, String indent, String newline) {
        StringBuilder b = new StringBuilder();
        b.append(indent).append("- id: ").append(scalar(entry.id())).append(newline);
        String field = indent + "  ";
        b.append(field).append("component: ").append(scalar(entry.component().canonical())).append(newline);
        b.append(field).append("justification: ").append(scalar(entry.justification())).append(newline);
        if (entry.note() != null) {
            b.append(field).append("note: ").append(scalar(entry.note())).append(newline);
        }
        b.append(field).append("assessedBy:");
        if (entry.assessedBy() != null) {
            b.append(' ').append(scalar(entry.assessedBy()));
        }
        b.append(newline);
        b.append(field).append("approvedBy:").append(newline);
        b.append(field).append("approvedOn:").append(newline);
        b.append(field).append("expires: ").append(entry.expires()).append(newline);
        return b.toString();
    }

    /**
     * {@code value} as a YAML scalar: plain when it starts with a letter, holds only letters, digits, spaces and
     * {@code ._-/@+%()<>=_} (or a colon not followed by a space), does not end with a space, and is not a word YAML
     * reads as a boolean or null. Otherwise double-quoted, with every character outside printable ASCII escaped, so
     * a value with a colon, a hash, quotes, a line break or a bidi control reads back unchanged.
     */
    static String scalar(String value) {
        return isPlain(value) ? value : quoted(value);
    }

    private static boolean isPlain(String value) {
        if (value.isEmpty() || !isAsciiLetter(value.charAt(0)) || value.endsWith(" ")
                || RESERVED.contains(value.toLowerCase(Locale.ROOT))) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean next = i + 1 < value.length() && value.charAt(i + 1) != ' ';
            boolean allowed = isAsciiLetter(c) || (c >= '0' && c <= '9') || PLAIN_SYMBOLS.indexOf(c) >= 0
                    || c == ' ' || (c == ':' && next);
            if (!allowed) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /** A double-quoted scalar. The escapes are YAML's: two hex digits after x, four after u, eight after U. */
    private static String quoted(String value) {
        StringBuilder b = new StringBuilder("\"");
        value.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                b.append('\\').appendCodePoint(c);
            } else if (c >= 0x20 && c < 0x7F) {
                b.appendCodePoint(c);
            } else if (c <= 0xFF) {
                b.append('\\').append('x').append(String.format("%02X", c));
            } else if (c <= 0xFFFF) {
                b.append('\\').append('u').append(String.format("%04X", c));
            } else {
                b.append('\\').append('U').append(String.format("%08X", c));
            }
        });
        return b.append('"').toString();
    }

    /** One line of the file: where it starts, where its text ends, where the next line starts, and its text. */
    private record Line(int start, int end, int next, String text) {

        boolean blank() {
            return text.isBlank();
        }

        boolean comment() {
            return text.strip().startsWith("#");
        }

        int indent() {
            int i = 0;
            while (i < text.length() && text.charAt(i) == ' ') {
                i++;
            }
            return i;
        }

        /** A block sequence item at column {@code column}: a dash followed by a space or the end of the line. */
        boolean item(int column) {
            return indent() == column && text.length() > column && text.charAt(column) == '-'
                    && (text.length() == column + 1 || text.charAt(column + 1) == ' ');
        }
    }

    /**
     * Inserts the entry into text that {@link ConfigLoader} has loaded. Only lines are added; the verification
     * afterwards proves that they mean what they should.
     */
    private static String insert(String text, NotAffectedEntry entry, String entryYaml) {
        String newline = text.contains("\r\n") ? "\r\n" : "\n";
        List<Line> lines = lines(text);
        int key = -1;
        String rest = null;
        for (int i = 0; i < lines.size(); i++) {
            Matcher m = KEY.matcher(lines.get(i).text());
            if (m.matches()) {
                key = i;
                rest = m.group(1).strip();
                break;
            }
        }
        if (key < 0) {
            String separator = text.isEmpty() || text.endsWith("\n") ? "" : newline;
            return text + separator + "notAffected:" + newline + item(entry, "  ", newline);
        }
        if (!rest.isEmpty() && !rest.startsWith("#")) {
            throw unusual(entryYaml);
        }
        int first = -1;
        for (int i = key + 1; i < lines.size(); i++) {
            if (!lines.get(i).blank() && !lines.get(i).comment()) {
                first = i;
                break;
            }
        }
        if (first < 0 || (lines.get(first).indent() == 0 && !lines.get(first).item(0))) {
            return after(text, lines.get(key), item(entry, "  ", newline), newline); // notAffected: with no items
        }
        int column = lines.get(first).indent();
        if (!lines.get(first).item(column)) {
            throw unusual(entryYaml); // a mapping or a scalar under notAffected
        }
        int last = first;
        for (int i = first + 1; i < lines.size(); i++) {
            Line line = lines.get(i);
            if (line.blank()) {
                continue;
            }
            if (line.comment()) {
                if (line.indent() >= Math.max(column, 1)) {
                    last = i; // an indented comment belongs to the list
                }
                continue;
            }
            if (line.indent() > column || line.item(column)) {
                last = i;
                continue;
            }
            break;
        }
        return after(text, lines.get(last), item(entry, " ".repeat(column), newline), newline);
    }

    /** {@code text} with {@code lines} inserted after {@code line}. */
    private static String after(String text, Line line, String lines, String newline) {
        String separator = line.next() == line.end() ? newline : ""; // the last line had no line break
        return text.substring(0, line.next()) + separator + lines + text.substring(line.next());
    }

    /** The lines of {@code text}, without their line breaks; a byte order mark at the start is not part of a line. */
    private static List<Line> lines(String text) {
        List<Line> lines = new ArrayList<>();
        int start = !text.isEmpty() && text.charAt(0) == 0xFEFF ? 1 : 0;
        while (start < text.length()) {
            int lineFeed = text.indexOf('\n', start);
            int next = lineFeed < 0 ? text.length() : lineFeed + 1;
            int end = lineFeed < 0 ? text.length() : lineFeed;
            if (end > start && text.charAt(end - 1) == '\r') {
                end--;
            }
            lines.add(new Line(start, end, next, text.substring(start, end)));
            start = next;
        }
        return lines;
    }

    /**
     * {@code newText} when it is at most {@link #MAX_BYTES}, loads, and is {@code before} plus {@code entry}: the
     * same settings and the same entries in the same order, then the new one.
     */
    private static Edit verified(WitnyxConfig before, String newText, NotAffectedEntry entry, String entryYaml) {
        if (newText.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw refusal("With the new entry, " + FILE + " would be larger than 256 KiB, so nothing was written.",
                    entryYaml);
        }
        WitnyxConfig after;
        try {
            after = new ConfigLoader().parse(newText, FILE);
        } catch (WitnyxException e) {
            throw refusal("The edited " + FILE + " would not load, so nothing was written: " + e.getMessage(),
                    entryYaml);
        }
        List<NotAffectedEntry> entries = new ArrayList<>(before.notAffected());
        entries.add(entry);
        if (!after.equals(new WitnyxConfig(before.failOn(), before.product(), before.securityTxtUrl(), entries,
                FILE))) {
            throw refusal("Adding the entry to " + FILE + " would change more than the notAffected list, so "
                    + "nothing was written.", entryYaml);
        }
        return new Edit(newText, entryYaml);
    }

    private static WitnyxException unusual(String entryYaml) {
        return refusal("The notAffected value in " + FILE + " is not a block list (for example a flow list such as "
                + "[], an anchor or an alias), so nothing was written.", entryYaml);
    }
}
