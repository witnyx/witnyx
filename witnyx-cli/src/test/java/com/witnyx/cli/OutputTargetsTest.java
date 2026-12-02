package com.witnyx.cli;

import com.witnyx.cli.OutputTargets.Format;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OutputTargetsTest {

    private static final String FORMAT_HINT =
            "Write FORMAT=PATH with FORMAT text, markdown, html, sarif or json, for example --output json=report.json.";

    private static void assertError(List<String> outputs, String message, String hint) {
        assertThatThrownBy(() -> OutputTargets.parse(outputs))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(message);
                    assertThat(e.hint()).isEqualTo(hint);
                });
    }

    @Test
    void noOutputsMeansNoFiles() {
        assertThat(OutputTargets.parse(List.of())).isEmpty();
    }

    @Test
    void parsesEveryFormatIgnoringCaseAndSpacesInFirstSeenOrder() {
        Map<Format, List<Path>> targets = OutputTargets.parse(List.of("json=report.json", " Markdown = summary.md",
                "SARIF=out/report.sarif", "text=report.txt", "HTML=out/report.html"));

        assertThat(targets.keySet()).containsExactly(Format.JSON, Format.MARKDOWN, Format.SARIF, Format.TEXT,
                Format.HTML);
        assertThat(targets.get(Format.JSON)).containsExactly(Path.of("report.json"));
        assertThat(targets.get(Format.MARKDOWN)).containsExactly(Path.of("summary.md"));
        assertThat(targets.get(Format.SARIF)).containsExactly(Path.of("out/report.sarif"));
        assertThat(targets.get(Format.TEXT)).containsExactly(Path.of("report.txt"));
        assertThat(targets.get(Format.HTML)).containsExactly(Path.of("out/report.html"));
    }

    @Test
    void namesEachFormatInLowerCase() {
        assertThat(List.of(Format.values())).extracting(Format::id)
                .containsExactly("text", "markdown", "html", "sarif", "json");
    }

    @Test
    void aFormatMayNameSeveralFiles() {
        assertThat(OutputTargets.parse(List.of("json=a.json", "json=copies/a.json")).get(Format.JSON))
                .containsExactly(Path.of("a.json"), Path.of("copies/a.json"));
    }

    @Test
    void theSameFileTwiceForOneFormatIsWrittenOnce() {
        assertThat(OutputTargets.parse(List.of("json=a.json", "json=./a.json")).get(Format.JSON))
                .containsExactly(Path.of("a.json"));
    }

    @Test
    void theTargetsCannotBeChanged() {
        Map<Format, List<Path>> targets = OutputTargets.parse(List.of("json=a.json"));

        assertThatThrownBy(() -> targets.put(Format.TEXT, List.of())).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> targets.get(Format.JSON).add(Path.of("b.json")))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void rejectsAnOutputWithoutAnEqualsSign() {
        assertError(List.of("report.json"), "--output 'report.json' is not FORMAT=PATH.", FORMAT_HINT);
    }

    @Test
    void rejectsAnOutputWithoutAFormat() {
        assertError(List.of("=report.json"), "--output '=report.json' has no format.", FORMAT_HINT);
    }

    @Test
    void rejectsAnUnknownFormat() {
        assertError(List.of("pdf=report.pdf"), "--output 'pdf=report.pdf' has an unknown format 'pdf'.",
                "Supported formats: text, markdown, html, sarif, json.");
    }

    @Test
    void rejectsAnOutputWithoutAPath() {
        assertError(List.of("json="), "--output 'json=' has no path.", FORMAT_HINT);
        assertError(List.of("json=  "), "--output 'json=  ' has no path.", FORMAT_HINT);
    }

    @Test
    void rejectsStandardOutput() {
        assertError(List.of("json=-"),
                "--output 'json=-' would write to standard output, which this version does not support.",
                "Write the report to a file, for example --output json=report.json.");
    }

    @Test
    void rejectsOneFileForTwoFormats() {
        assertError(List.of("json=r.out", "sarif=r.out"), "--output names r.out for both json and sarif.",
                "Give each format its own file.");
    }
}
