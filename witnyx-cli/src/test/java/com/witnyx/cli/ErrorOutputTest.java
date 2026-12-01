package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The one place that prints errors (Plan 4A ruling 3); the CLI tests cover how each command uses it. */
class ErrorOutputTest {

    private static final WitnyxException ERROR = new WitnyxException(ErrorCode.CONFIG,
            "bad" + (char) 0x1B + "[31m", "fix" + (char) 0x202E + "it", false);

    @TempDir
    Path dir;

    @Test
    void aPersonGetsTheErrorAndItsHintWithOutsideTextEscaped() {
        StringWriter err = new StringWriter();

        ErrorOutput.printHuman(ERROR, new PrintWriter(err));

        assertThat(err.toString().lines()).containsExactly(
                "error WX-CONFIG: bad" + "\\" + "u001b[31m",
                "hint: fix" + "\\" + "u202eit");
    }

    @Test
    void anErrorWithoutAHintIsOneLine() {
        StringWriter err = new StringWriter();

        ErrorOutput.printHuman(new WitnyxException(ErrorCode.INTERNAL, "boom", null, false), new PrintWriter(err));

        assertThat(err.toString().lines()).containsExactly("error WX-INTERNAL: boom");
    }

    @Test
    void theNoteOnATargetThatCannotBeWrittenHasThePrefixInAgentModeOnly() throws IOException {
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path unwritable = blocker.resolve("report.json");
        Path written = dir.resolve("out/report.json");
        StringWriter agent = new StringWriter();
        StringWriter human = new StringWriter();

        ErrorOutput.writeErrorDocument(ERROR, List.of(unwritable, written), new PrintWriter(agent), true);
        ErrorOutput.writeErrorDocument(ERROR, List.of(unwritable, written), new PrintWriter(human), false);

        assertThat(agent.toString().lines()).singleElement().asString()
                .startsWith("witnyx: note: the error document was not written: Could not write " + unwritable);
        assertThat(human.toString().lines()).singleElement().asString()
                .startsWith("note: the error document was not written: Could not write " + unwritable);
        assertThat(Files.readString(written)).contains("\"WX-CONFIG\"");
    }

    @Test
    void anUnexpectedFailureIsInternalWithTheIssuesHint() {
        IllegalStateException cause = new IllegalStateException("boom");

        WitnyxException internal = ErrorOutput.internal(cause);

        assertThat(internal.code()).isEqualTo(ErrorCode.INTERNAL);
        assertThat(internal.getMessage()).isEqualTo("java.lang.IllegalStateException: boom");
        assertThat(internal.hint())
                .isEqualTo("please report this at https://github.com/witnyx/witnyx/issues");
        assertThat(internal.retryable()).isFalse();
        assertThat(internal).hasCause(cause);
    }

    @Test
    void noTargetsWriteNothing() {
        StringWriter err = new StringWriter();

        ErrorOutput.writeErrorDocument(ERROR, List.of(), new PrintWriter(err), true);

        assertThat(err.toString()).isEmpty();
    }
}
