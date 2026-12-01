package com.witnyx.core.testing;

/** Expected text for writer tests, shared so no test class keeps its own copy. */
public final class TestText {

    private TestText() {
    }

    /**
     * The six-character escape that {@code TerminalText.safe} writes for {@code codePoint}: a backslash, {@code u}
     * and four lower-case hex digits. Built at run time, so the source holds no backslash-u escape.
     */
    public static String u(int codePoint) {
        return "\\" + String.format("u%04x", codePoint);
    }
}
