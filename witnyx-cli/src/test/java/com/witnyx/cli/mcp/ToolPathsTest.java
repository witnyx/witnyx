package com.witnyx.cli.mcp;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Tool paths stay inside the server's root, by their real paths (Plan 5 ruling 12). */
class ToolPathsTest {

    @TempDir
    Path dir;

    /** The server's root, a folder inside the test's folder, so that ".." from it lands somewhere real. */
    private Path root;

    @BeforeEach
    void setUp() throws IOException {
        root = Files.createDirectories(dir.resolve("repo")).toRealPath();
    }

    private static void assertOutside(Path root, String argument, String name) {
        assertThatThrownBy(() -> ToolPaths.resolve(root, argument, name))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage())
                            .isEqualTo(name + " is outside the folder this MCP server was started for.");
                    assertThat(e.hint()).isEqualTo("Give a path inside the folder witnyx mcp was started for, "
                            + "relative to that folder; for a repository elsewhere, start a server there.");
                    assertThat(e.retryable()).isFalse();
                });
    }

    /** Skips the test where the file system cannot make symbolic links. */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    @Test
    void aRelativePathResolvesAgainstTheRoot() throws IOException {
        Path sbom = Files.writeString(root.resolve("bom.json"), "{}");

        assertThat(ToolPaths.resolve(root, "bom.json", "sbom")).isEqualTo(sbom);
        assertThat(ToolPaths.resolve(root, "./target/../bom.json", "sbom")).isEqualTo(sbom);
        assertThat(ToolPaths.resolve(root, ".", "repoDir")).isEqualTo(root);
    }

    @Test
    void anAbsolutePathInsideTheRootIsAllowedAndTakenByItsRealPath() throws IOException {
        Path sbom = Files.writeString(root.resolve("bom.json"), "{}");

        assertThat(ToolPaths.resolve(root, sbom.toString(), "sbom")).isEqualTo(sbom);
        // The test's folder may itself be reached through a link, such as /var on macOS.
        assertThat(ToolPaths.resolve(dir.resolve("repo"), dir.resolve("repo/bom.json").toString(), "sbom"))
                .isEqualTo(sbom);
    }

    @Test
    void aPathThatDoesNotExistInsideTheRootIsReturnedForTheCallerToReport() {
        assertThat(ToolPaths.resolve(root, "target/missing.json", "sbom"))
                .isEqualTo(root.resolve("target/missing.json"));
        assertThat(ToolPaths.resolve(root, "missing/../bom.json", "sbom")).isEqualTo(root.resolve("bom.json"));
    }

    @Test
    void anAbsolutePathOutsideTheRootIsRefused() throws IOException {
        Path secret = Files.writeString(dir.resolve("secret.json"), "s3cr3t-token");

        assertOutside(root, secret.toString(), "sbom");
        assertOutside(root, dir.toString(), "repoDir");
        assertOutside(root, dir.resolve("missing.json").toString(), "sbom");
    }

    @Test
    void dotDotThatLeavesTheRootIsRefused() throws IOException {
        Files.writeString(dir.resolve("secret.json"), "s3cr3t-token");
        Files.createDirectories(root.resolve("app"));

        assertOutside(root, "../secret.json", "sbom");
        assertOutside(root, "app/../../secret.json", "sbom");
        assertOutside(root, "..", "repoDir");
        assertOutside(root, "missing/../../secret.json", "sbom");
    }

    @Test
    void aLinkInsideTheRootThatLeadsOutsideIsRefused() throws IOException {
        Path secret = Files.writeString(dir.resolve("secret.json"), "s3cr3t-token");
        link(root.resolve("bom.json"), secret);
        link(root.resolve("elsewhere"), dir);

        assertOutside(root, "bom.json", "sbom");
        assertOutside(root, "elsewhere", "repoDir");
        assertOutside(root, "elsewhere/secret.json", "sbom");
        assertOutside(root, "elsewhere/missing.json", "sbom");
    }

    @Test
    void aLinkThatStaysInsideIsFollowedAndOneThatLeadsNowhereIsRefused() throws IOException {
        Path target = Files.writeString(Files.createDirectories(root.resolve("target")).resolve("bom.json"), "{}");
        link(root.resolve("bom.json"), target);
        link(root.resolve("dangling.json"), root.resolve("not-yet.json"));

        assertThat(ToolPaths.resolve(root, "bom.json", "sbom")).isEqualTo(target);
        assertOutside(root, "dangling.json", "sbom");
    }

    @Test
    void dotDotAfterAMissingNameDoesNotStepBackIntoALinkThatLeadsOutside() throws IOException {
        Files.writeString(dir.resolve("secret.json"), "s3cr3t-token");
        link(root.resolve("elsewhere"), dir);

        assertOutside(root, "missing/../elsewhere", "repoDir");
        assertOutside(root, "missing/../elsewhere/secret.json", "sbom");
        assertOutside(root, "a/b/../../elsewhere/secret.json", "sbom");
    }

    @Test
    void aPathTheFileSystemCannotNameIsRefused() {
        assertThatThrownBy(() -> ToolPaths.resolve(root, "bom" + (char) 0 + ".json", "sbom"))
                .isInstanceOf(WitnyxException.class)
                .hasMessage("sbom is not a valid path.");
    }
}
