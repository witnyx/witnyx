package com.witnyx.cli.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code server.json} is the entry of {@code witnyx mcp} in the official MCP registry, and the image is linked to it
 * by a label. The registry reads the label {@code io.modelcontextprotocol.server.name} from the image's config and
 * refuses the entry when it differs from the entry's name, so the two files change together. The workflow
 * {@code mcp-registry.yml} fills in the version and the image's tag and digest when it publishes; the file holds
 * {@code 0.0.0} in their place.
 */
class McpRegistryEntryTest {

    /** Surefire runs the CLI tests in witnyx-cli, so the repository root is "..", as in DocsSite. */
    private static final Path ROOT = Path.of("..");

    private static final String NAME = "io.github.witnyx/witnyx";

    private static final String IMAGE = "ghcr.io/witnyx/witnyx";

    /** The folder the repository is mounted at: the image's working folder and the server's --repo-dir. */
    private static final String FOLDER = "/work";

    private static JsonNode entry() throws IOException {
        return new ObjectMapper().readTree(Files.readString(ROOT.resolve("server.json")));
    }

    private static String dockerfile() throws IOException {
        return Files.readString(ROOT.resolve("Dockerfile"));
    }

    /** The values of every LABEL key in the Dockerfile, in order. */
    private static List<String> labels(String dockerfile, String key) {
        List<String> values = new ArrayList<>();
        Matcher matcher = Pattern.compile(Pattern.quote(key) + "=\"([^\"]*)\"").matcher(dockerfile);
        while (matcher.find()) {
            values.add(matcher.group(1));
        }
        return values;
    }

    private static JsonNode onlyPackage() throws IOException {
        JsonNode packages = entry().path("packages");
        assertThat(packages.size()).as("packages in server.json").isEqualTo(1);
        return packages.get(0);
    }

    @Test
    void theNameIsTheLabelOfTheImage() throws IOException {
        assertThat(entry().path("name").asText()).isEqualTo(NAME);
        assertThat(labels(dockerfile(), "io.modelcontextprotocol.server.name")).containsExactly(NAME);
    }

    @Test
    void theDescriptionFitsTheRegistry() throws IOException {
        String description = entry().path("description").asText();
        assertThat(description).isNotBlank();
        assertThat(description.length()).as("the registry's limit").isLessThanOrEqualTo(100);
        assertThat(description.toLowerCase(Locale.ROOT)).doesNotContain("complian");
    }

    @Test
    void theVersionAndTheImageTagArePlaceholdersForTheWorkflow() throws IOException {
        assertThat(entry().path("version").asText()).isEqualTo("0.0.0");
        JsonNode pkg = onlyPackage();
        assertThat(pkg.path("registryType").asText()).isEqualTo("oci");
        assertThat(pkg.path("identifier").asText()).isEqualTo(IMAGE + ":0.0.0");
        // The registry refuses a version field on an OCI package: the version is the image's tag.
        assertThat(pkg.has("version")).isFalse();
        assertThat(Files.readString(ROOT.resolve(Path.of(".github", "workflows", "mcp-registry.yml"))))
                .contains("server.json")
                .contains(IMAGE);
    }

    @Test
    void theServerRunsOverStandardInputAndOutputInTheMountedRepository() throws IOException {
        JsonNode pkg = onlyPackage();
        assertThat(pkg.path("transport").path("type").asText()).isEqualTo("stdio");

        JsonNode mount = argument(pkg.path("runtimeArguments"), "--mount");
        assertThat(mount.path("isRequired").asBoolean()).isTrue();
        assertThat(mount.path("value").asText()).isEqualTo("type=bind,src={repo_dir},dst=" + FOLDER);
        assertThat(mount.path("variables").path("repo_dir").path("format").asText()).isEqualTo("filepath");
        assertThat(mount.path("variables").path("repo_dir").path("isRequired").asBoolean()).isTrue();

        // Only Linux needs --user, so a client may leave it out.
        assertThat(argument(pkg.path("runtimeArguments"), "--user").path("isRequired").asBoolean()).isFalse();

        JsonNode args = pkg.path("packageArguments");
        assertThat(args.size()).isEqualTo(2);
        assertThat(args.get(0).path("type").asText()).isEqualTo("positional");
        assertThat(args.get(0).path("value").asText()).isEqualTo("mcp");
        assertThat(args.get(1).path("type").asText()).isEqualTo("named");
        assertThat(args.get(1).path("name").asText()).isEqualTo("--repo-dir");
        assertThat(args.get(1).path("value").asText()).isEqualTo(FOLDER);

        assertThat(dockerfile()).containsOnlyOnce("WORKDIR " + FOLDER + "\n");
    }

    private static JsonNode argument(JsonNode arguments, String name) {
        for (JsonNode argument : arguments) {
            if (argument.path("type").asText().equals("named") && argument.path("name").asText().equals(name)) {
                return argument;
            }
        }
        throw new AssertionError("no runtime argument " + name + " in server.json");
    }
}
