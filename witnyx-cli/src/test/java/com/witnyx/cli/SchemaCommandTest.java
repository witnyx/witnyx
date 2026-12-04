package com.witnyx.cli;

import com.witnyx.core.report.Schemas;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class SchemaCommandTest {

    private final StringWriter out = new StringWriter();
    private final StringWriter err = new StringWriter();

    private int run(String... args) {
        CommandLine cmd = Main.commandLine(CliHarness.plain());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }

    private static String bundled(String name) throws IOException {
        try (InputStream in = SchemaCommandTest.class.getResourceAsStream(Schemas.resource(name))) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void printsTheReportSchemaByDefault() throws IOException {
        assertThat(run("schema")).isZero();
        assertThat(out.toString()).isEqualTo(bundled("report"));
        assertThat(err.toString()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"report", "error", "config", "init", "help", "upload", "diff", "vex"})
    void printsEachSchemaExactlyAsBundled(String name) throws IOException {
        assertThat(run("schema", name)).isZero();
        assertThat(out.toString()).isEqualTo(bundled(name));
    }

    @Test
    void theNameIgnoresLetterCase() throws IOException {
        assertThat(run("schema", "Config")).isZero();
        assertThat(out.toString()).isEqualTo(bundled("config"));
    }

    @Test
    void rejectsAnUnknownName() {
        assertThat(run("schema", "sarif")).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-CONFIG: Unknown schema 'sarif'.")
                .contains("hint: Use one of: report, error, config, init, help, upload, diff, vex.");
        assertThat(out.toString()).isEmpty();
    }

    @Test
    void theMainHelpListsTheCommand() {
        assertThat(run("--help")).isZero();
        assertThat(out.toString()).contains("schema");
    }

    @Test
    void anUnknownNameIsExactlyTheErrorAndItsHintWithTheNameEscaped() {
        assertThat(run("schema", "::sarif" + (char) 0x1B)).isEqualTo(2);
        assertThat(err.toString().lines()).containsExactly(
                "error WX-CONFIG: Unknown schema '" + "\\" + "u003a:sarif" + "\\" + "u001b'.",
                "hint: Use one of: report, error, config, init, help, upload, diff, vex.");
        assertThat(out.toString()).isEmpty();
    }
}
