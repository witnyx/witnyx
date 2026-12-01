package com.witnyx.cli.mcp;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** The diff that propose_not_affected returns: one hunk, three lines of context, deterministic. */
class UnifiedDiffTest {

    @Test
    void equalTextsHaveNoDiff() {
        assertThat(UnifiedDiff.of("version: 1\n", "version: 1\n", ".witnyx.yml")).isEmpty();
    }

    @Test
    void aNewFileIsDiffedAgainstDevNull() {
        assertThat(UnifiedDiff.of(null, "version: 1\nnotAffected:\n", ".witnyx.yml")).isEqualTo("""
                --- /dev/null
                +++ b/.witnyx.yml
                @@ -0,0 +1,2 @@
                +version: 1
                +notAffected:
                """);
    }

    @Test
    void anInsertionShowsThreeLinesOfContextOnEachSide() {
        String old = "a\nb\nc\nd\ne\nf\ng\nh\n";
        String changed = "a\nb\nc\nd\nX\nY\ne\nf\ng\nh\n";

        assertThat(UnifiedDiff.of(old, changed, ".witnyx.yml")).isEqualTo("""
                --- a/.witnyx.yml
                +++ b/.witnyx.yml
                @@ -2,6 +2,8 @@
                 b
                 c
                 d
                +X
                +Y
                 e
                 f
                 g
                """);
    }

    @Test
    void aRemovalNearTheStartHasLessContext() {
        assertThat(UnifiedDiff.of("a\nb\nc\n", "a\nc\n", "f.yml")).isEqualTo("""
                --- a/f.yml
                +++ b/f.yml
                @@ -1,3 +1,2 @@
                 a
                -b
                 c
                """);
    }

    @Test
    void aLastLineWithoutALineBreakIsMarked() {
        assertThat(UnifiedDiff.of("version: 1", "version: 1\nnotAffected:\n", "f.yml")).isEqualTo("""
                --- a/f.yml
                +++ b/f.yml
                @@ -1,1 +1,2 @@
                -version: 1
                \\ No newline at end of file
                +version: 1
                +notAffected:
                """);
    }

    @Test
    void windowsLineBreaksStayInTheLines() {
        assertThat(UnifiedDiff.of("a\r\nb\r\n", "a\r\nX\r\nb\r\n", "f.yml"))
                .isEqualTo("--- a/f.yml\n+++ b/f.yml\n@@ -1,2 +1,3 @@\n a\r\n+X\r\n b\r\n");
    }
}
