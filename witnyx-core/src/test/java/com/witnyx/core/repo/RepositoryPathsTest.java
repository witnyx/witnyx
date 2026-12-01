package com.witnyx.core.repo;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RepositoryPathsTest {

    @TempDir
    Path root;

    /** Creates a symbolic link, or skips the test where the file system cannot (Windows without the privilege). */
    private static void link(Path link, Path target) {
        try {
            Files.createDirectories(link.getParent());
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    @Test
    void withoutALinkOnTheWayItIsEmpty() throws IOException {
        Files.createDirectories(root.resolve("build/reports"));
        Files.writeString(root.resolve("build/reports/bom.json"), "{}");

        assertThat(RepositoryPaths.firstLink(root, "build/reports/bom.json")).isEmpty();
        assertThat(RepositoryPaths.firstLink(root, "build/reports/missing.json")).isEmpty();
        assertThat(RepositoryPaths.firstLink(root, "missing/bom.json")).isEmpty();
    }

    @Test
    void aLinkedFileIsTheLink(@TempDir Path outside) throws IOException {
        Path secret = Files.writeString(outside.resolve("secret.json"), "{}");
        link(root.resolve("bom.json"), secret);

        assertThat(RepositoryPaths.firstLink(root, "bom.json")).hasValue(root.resolve("bom.json"));
    }

    @Test
    void aLinkedFolderOnTheWayIsTheLink(@TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("bom.json"), "{}");
        link(root.resolve("build/reports"), outside);

        assertThat(RepositoryPaths.firstLink(root, "build/reports/bom.json")).hasValue(root.resolve("build/reports"));
    }

    @Test
    void aDanglingLinkIsALinkToo() {
        link(root.resolve("bom.json"), root.resolve("gone.json"));

        assertThat(RepositoryPaths.firstLink(root, "bom.json")).hasValue(root.resolve("bom.json"));
    }

    @Test
    void aDotOrDotDotPartIsRefused() {
        assertThatThrownBy(() -> RepositoryPaths.firstLink(root, "../.witnyx.yml"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("A path below the repository has no . or .. parts: ../.witnyx.yml");
        assertThatThrownBy(() -> RepositoryPaths.firstLink(root, "build/./bom.json"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theRootItselfIsNotChecked(@TempDir Path outside) throws IOException {
        Path real = Files.createDirectories(outside.resolve("real"));
        Files.writeString(real.resolve("bom.json"), "{}");
        Path linkedRoot = root.resolve("repo");
        link(linkedRoot, real);

        assertThat(RepositoryPaths.firstLink(linkedRoot, "bom.json")).isEmpty();
    }
}
