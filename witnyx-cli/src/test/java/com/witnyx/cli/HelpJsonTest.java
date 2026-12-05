package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine.Model.CommandSpec;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class HelpJsonTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private CliHarness cli;

    @BeforeEach
    void setUp() throws IOException {
        cli = new CliHarness(dir);
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    /** The reference of {@code command}, checked for exit 0, no error output and the help schema. */
    private JsonNode reference(String... command) throws IOException {
        List<String> args = new ArrayList<>(List.of(command));
        args.addAll(List.of("--help", "--format", "json"));
        CliHarness.Run run = cli.run(args.toArray(String[]::new));
        assertThat(run.exitCode()).isZero();
        assertThat(run.err()).isEmpty();
        SchemaAssert.assertValid(Schemas.resource("help"), run.out());
        return MAPPER.readTree(run.out());
    }

    private static List<String> texts(JsonNode array) {
        List<String> texts = new ArrayList<>();
        array.forEach(node -> texts.add(node.asText()));
        return texts;
    }

    private static JsonNode option(JsonNode reference, String name) {
        for (JsonNode option : reference.path("options")) {
            if (texts(option.path("names")).contains(name)) {
                return option;
            }
        }
        throw new AssertionError("no option " + name + " in " + reference.path("command").asText());
    }

    /** The command's model, as the parser sees it (Main.commandLine adds --format through HelpJson.install). */
    private static CommandSpec model(String... path) {
        picocli.CommandLine command = Main.commandLine(CliHarness.plain());
        for (String name : path) {
            command = command.getSubcommands().get(name);
        }
        return command.getCommandSpec();
    }

    @Test
    void describesTheRootCommand() throws IOException {
        JsonNode root = reference();

        assertThat(root.path("schema").asText()).isEqualTo(HelpJson.SCHEMA);
        assertThat(root.path("command").asText()).isEqualTo("witnyx");
        assertThat(root.path("usage").asText()).startsWith("witnyx ");
        assertThat(root.path("subcommands").findValuesAsText("name"))
                .containsExactly("check", "diff", "upload", "init", "mcp", "cache", "vex", "schema", "version");
        assertThat(root.path("exitCodes").findValuesAsText("code")).containsExactly("0", "2");
        assertThat(option(root, "--format").path("label").asText()).isEqualTo("FORMAT");
    }

    @Test
    void describesCheckWithItsThreeExitCodes() throws IOException {
        JsonNode check = reference("check");

        assertThat(check.path("command").asText()).isEqualTo("witnyx check");
        assertThat(check.path("usage").asText()).startsWith("witnyx check ");
        assertThat(check.path("parameters").findValuesAsText("label")).containsExactlyElementsOf(
                model("check").positionalParameters().stream().map(p -> p.paramLabel()).toList());
        assertThat(check.path("exitCodes").findValuesAsText("code")).containsExactly("0", "1", "2");
        assertThat(check.path("exitCodes").get(1).path("meaning").asText()).contains("not a tool failure");
        assertThat(option(check, "--timeout").path("label").asText()).isEqualTo("SECONDS");
        assertThat(option(check, "--timeout").path("defaultValue").asText()).isEqualTo("120");
        assertThat(option(check, "--output").path("repeatable").asBoolean()).isTrue();
        assertThat(option(check, "--agent").path("negatable").asBoolean()).isTrue();
        assertThat(option(check, "--strict").has("label")).isFalse();
    }

    @Test
    void listsEveryVisibleOptionOfCheckAndNoHiddenOne() throws IOException {
        JsonNode check = reference("check");
        List<List<String>> documented = new ArrayList<>();
        check.path("options").forEach(option -> documented.add(texts(option.path("names"))));

        List<List<String>> visible = model("check").options().stream()
                .filter(option -> !option.hidden())
                .map(option -> List.of(option.names()))
                .toList();

        assertThat(documented).containsExactlyElementsOf(visible);
        assertThat(model("check").options()).anyMatch(option -> option.hidden());
        assertThat(check.toString()).doesNotContain("--osv-url", "--kev-url", "--euvd-url", "--eol-url");
    }

    @Test
    void describesCacheUpdateWithoutItsTestUrls() throws IOException {
        JsonNode update = reference("cache", "update");

        assertThat(update.path("command").asText()).isEqualTo("witnyx cache update");
        assertThat(option(update, "--cache-dir").path("label").asText()).isEqualTo("DIR");
        assertThat(option(update, "--timeout").path("defaultValue").asText()).isEqualTo("120");
        assertThat(update.toString()).doesNotContain("--kev-url", "--euvd-url", "--eol-url");
        assertThat(update.path("exitCodes").findValuesAsText("code")).containsExactly("0", "2");
        assertThat(reference("cache").path("subcommands").findValuesAsText("name")).containsExactly("update");
    }

    @Test
    void describesMcpWithoutItsTestUrls() throws IOException {
        JsonNode mcp = reference("mcp");

        assertThat(mcp.path("command").asText()).isEqualTo("witnyx mcp");
        assertThat(mcp.path("description").asText()).startsWith("Start an MCP server for coding agents");
        assertThat(mcp.path("exitCodes").findValuesAsText("code")).containsExactly("0", "2");
        assertThat(mcp.toString()).doesNotContain("--osv-url", "--kev-url", "--euvd-url", "--eol-url");
        assertThat(model("mcp").options()).anyMatch(option -> option.hidden());
    }

    /** Plan U ruling 14: upload's exit code 0 also covers an upload that was not recorded. */
    @Test
    void describesUploadWithItsTwoExitCodesAndItsServerAddress() throws IOException {
        JsonNode upload = reference("upload");

        assertThat(upload.path("command").asText()).isEqualTo("witnyx upload");
        assertThat(upload.path("description").asText()).startsWith("Send an SBOM, and the report that check wrote");
        assertThat(upload.path("parameters")).isEmpty();
        assertThat(upload.path("exitCodes").findValuesAsText("code")).containsExactly("0", "2");
        assertThat(upload.path("exitCodes").get(0).path("meaning").asText()).isEqualTo("The service recorded the "
                + "upload; or it did not, and --require-upload was not given: a warning, and the failure is "
                + "remembered and reported with the next upload that succeeds.");
        assertThat(upload.path("exitCodes").get(1).path("meaning").asText()).isEqualTo("The arguments could not be "
                + "parsed, or the service did not record the upload and --require-upload was given.");
        assertThat(option(upload, "--sbom").path("label").asText()).isEqualTo("FILE");
        assertThat(option(upload, "--sbom").path("description").asText()).endsWith("Required.");
        assertThat(option(upload, "--env").path("description").asText()).endsWith("Required.");
        assertThat(option(upload, "--event").path("defaultValue").asText()).isEqualTo("deploy");
        assertThat(option(upload, "--require-upload").has("label")).isFalse();
        assertThat(option(upload, "--agent").path("negatable").asBoolean()).isTrue();
        assertThat(option(upload, "--api-url").path("label").asText()).isEqualTo("URL");
        assertThat(option(upload, "--api-url").path("description").asText())
                .contains("WITNYX_API_URL", "https", "nothing is sent");
        assertThat(model("upload").options()).noneMatch(option -> option.hidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "check", "diff", "upload", "init", "mcp", "cache", "cache update", "vex", "vex export",
            "vex import", "schema", "version"})
    void everyCommandHasAnAsciiReferenceThatMatchesTheSchema(String command) throws IOException {
        List<String> args = new ArrayList<>(command.isEmpty() ? List.of() : List.of(command.split(" ")));
        args.addAll(List.of("--help", "--format", "json"));

        CliHarness.Run run = cli.run(args.toArray(String[]::new));

        assertThat(run.exitCode()).isZero();
        SchemaAssert.assertValid(Schemas.resource("help"), run.out());
        assertThat(run.out().chars()).allMatch(c -> c < 0x80);
        assertThat(MAPPER.readTree(run.out()).path("command").asText())
                .isEqualTo(("witnyx " + command).strip());
    }

    @Test
    void formatTextPrintsTheUsualHelp() {
        String usual = cli.run("check", "--help").out();

        CliHarness.Run text = cli.run("check", "--help", "--format", "text");

        assertThat(text.exitCode()).isZero();
        assertThat(text.out()).isEqualTo(usual).contains("--format=FORMAT");
    }

    @Test
    void theFormatIgnoresLetterCase() throws IOException {
        CliHarness.Run run = cli.run("version", "--help", "--format", "JSON");

        assertThat(run.exitCode()).isZero();
        assertThat(MAPPER.readTree(run.out()).path("command").asText()).isEqualTo("witnyx version");
    }

    /** Human mode: Task 7's ParseErrorHandler prints picocli's message and the usage, as for any bad argument. */
    @Test
    void formatWithoutHelpIsAConfigError() {
        CliHarness.Run run = cli.run(cli.checkArgs("check", "bom.json", "--format", "json"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("--format works only together with --help.").contains("Usage:");
        assertThat(run.out()).isEmpty();
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void anUnknownFormatIsAConfigError() {
        CliHarness.Run run = cli.run("check", "--help", "--format", "yaml");

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("--format must be text or json, not 'yaml'.").contains("Usage:");
        assertThat(run.out()).isEmpty();
    }

    /** Agent mode: the same error as one WX-CONFIG error document on standard output (rulings 5 and 19). */
    @Test
    void inAgentModeAMisusedFormatPrintsTheErrorDocument() throws IOException {
        CliHarness.Run run = cli.run(cli.checkArgs("check", "--format", "json", "--agent"));

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode error = AgentModeTest.onlyDocument(run.out()).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("--format works only together with --help.");
        assertThat(error.path("hint").asText()).isEqualTo("Run witnyx check --help to see the options.");
        assertThat(run.err().lines().toList())
                .containsExactly("witnyx: error WX-CONFIG: --format works only together with --help.");
        assertThat(cli.server().requests()).isEmpty();
    }

    /** The longest name of each option, in the reference's order. */
    private static List<String> longNames(JsonNode reference) {
        List<String> names = new ArrayList<>();
        reference.path("options").forEach(option -> names.add(texts(option.path("names")).getLast()));
        return names;
    }

    @Test
    void theSharedOptionsKeepTheirPlaceLabelAndDefault() throws IOException {
        JsonNode check = reference("check");
        JsonNode init = reference("init");
        JsonNode update = reference("cache", "update");
        JsonNode version = reference("version");
        JsonNode mcp = reference("mcp");
        JsonNode upload = reference("upload");

        assertThat(longNames(check)).containsExactly("--fail-on", "--repo-dir", "--config", "--security-txt-url",
                "--security-md-url", "--output", "--product-name", "--product-version", "--support-until",
                "--no-color", "--agent", "--strict", "--offline", "--timeout", "--cache-dir", "--help", "--version",
                "--format");
        assertThat(longNames(init)).containsExactly("--repo-dir", "--write", "--agent", "--help", "--version",
                "--format");
        assertThat(longNames(update)).containsExactly("--cache-dir", "--timeout", "--help", "--version", "--format");
        assertThat(longNames(version)).containsExactly("--cache-dir", "--help", "--version", "--format");
        assertThat(longNames(mcp)).containsExactly("--repo-dir", "--cache-dir", "--timeout", "--help", "--version",
                "--format");
        assertThat(longNames(upload)).containsExactly("--api-url", "--sbom", "--report", "--env", "--event", "--commit",
                "--require-upload", "--agent", "--timeout", "--cache-dir", "--help", "--version", "--format");
        for (JsonNode reference : List.of(check, init, mcp)) {
            assertThat(option(reference, "--repo-dir").path("label").asText()).isEqualTo("DIR");
            assertThat(option(reference, "--repo-dir").path("defaultValue").asText()).isEqualTo(".");
        }
        for (JsonNode reference : List.of(check, update, version, mcp, upload)) {
            assertThat(option(reference, "--cache-dir").path("label").asText()).isEqualTo("DIR");
            assertThat(option(reference, "--cache-dir").has("defaultValue")).isFalse();
        }
        for (JsonNode reference : List.of(check, update, mcp, upload)) {
            assertThat(option(reference, "--timeout").path("label").asText()).isEqualTo("SECONDS");
            assertThat(option(reference, "--timeout").path("defaultValue").asText()).isEqualTo("120");
        }
    }

    @Test
    void eachSharedOptionHasOneDescriptionInEveryCommand() throws IOException {
        String repoDir = "The repository root (default: the current directory).";
        String cacheDir = "Cache directory for public data (default: the platform's cache folder).";
        String timeout = "Time budget in seconds (default: 120).";

        for (String[] command : List.of(new String[] {"check"}, new String[] {"init"}, new String[] {"mcp"})) {
            assertThat(option(reference(command), "--repo-dir").path("description").asText()).isEqualTo(repoDir);
        }
        for (String[] command : List.of(new String[] {"check"}, new String[] {"cache", "update"},
                new String[] {"version"}, new String[] {"mcp"}, new String[] {"upload"})) {
            assertThat(option(reference(command), "--cache-dir").path("description").asText()).isEqualTo(cacheDir);
        }
        for (String[] command : List.of(new String[] {"check"}, new String[] {"cache", "update"},
                new String[] {"mcp"}, new String[] {"upload"})) {
            assertThat(option(reference(command), "--timeout").path("description").asText()).isEqualTo(timeout);
        }
    }
}
