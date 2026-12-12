package com.witnyx.core.sbom;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.TestSbomHints;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SbomDiscoveryTest {

    private static final String LOOKED_FOR = "Looked for bom.json, bom.xml, *.cdx.json, *.cdx.xml, *.spdx.json, "
            + "target/bom.json, build/reports/bom.json.";

    @TempDir
    Path repo;

    private Path write(String name) throws IOException {
        Path file = repo.resolve(name);
        Files.createDirectories(file.getParent());
        return Files.writeString(file, "{}");
    }

    /** Creates a symbolic link, or skips the test where the file system cannot (Windows without the privilege). */
    private static void link(Path link, Path target) {
        try {
            Files.createDirectories(link.getParent());
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    private void assertFails(ErrorCode code, Consumer<WitnyxException> requirements) {
        assertThatThrownBy(() -> SbomDiscovery.find(repo)).isInstanceOfSatisfying(WitnyxException.class, e -> {
            assertThat(e.code()).isEqualTo(code);
            requirements.accept(e);
        });
    }

    @Test
    void thePatternsAreTheSpecsInItsOrder() {
        assertThat(SbomDiscovery.PATTERNS).containsExactly("bom.json", "bom.xml", "*.cdx.json", "*.cdx.xml",
                "*.spdx.json", "target/bom.json", "build/reports/bom.json");
    }

    @ParameterizedTest
    @ValueSource(strings = {"bom.json", "bom.xml", "app.cdx.json", "app.cdx.xml", "app.spdx.json", "target/bom.json",
            "build/reports/bom.json"})
    void findsTheFileOfEachPattern(String name) throws IOException {
        Path file = write(name);

        assertThat(SbomDiscovery.find(repo)).isEqualTo(file);
    }

    @Test
    void theFirstPatternWithAMatchWins() throws IOException {
        List<String> names = List.of("bom.json", "bom.xml", "app.cdx.json", "app.cdx.xml", "app.spdx.json",
                "target/bom.json", "build/reports/bom.json");
        for (String name : names) {
            write(name);
        }

        // Each time the winner is removed, the next pattern's file wins.
        for (String name : names) {
            assertThat(SbomDiscovery.find(repo)).isEqualTo(repo.resolve(name));
            Files.delete(repo.resolve(name));
        }
    }

    @Test
    void anEarlierMatchWinsOverALaterPatternWithSeveral() throws IOException {
        Path xml = write("bom.xml");
        write("app.cdx.json");
        write("lib.cdx.json");

        assertThat(SbomDiscovery.find(repo)).isEqualTo(xml);
    }

    @Test
    void twoMatchesForOnePatternAreAmbiguousAndListedInOrder() throws IOException {
        Path lib = write("lib.cdx.json");
        Path app = write("app.cdx.json");

        assertFails(ErrorCode.SBOM_AMBIGUOUS, e -> {
            assertThat(e.getMessage()).isEqualTo("Several SBOMs match *.cdx.json in " + repo + ": " + app + ", " + lib + ".");
            assertThat(e.hint()).isEqualTo("Pass the path of the SBOM to check, or - to read it from standard input.");
        });
    }

    @Test
    void theAmbiguousHintNamesNoRepositoryFile() throws IOException {
        String hostile = "a;b|c.cdx.json";
        try {
            write(hostile);
        } catch (IOException | java.nio.file.InvalidPathException e) {
            Assumptions.abort("this file system refuses the name: " + e);
        }
        write("lib.cdx.json");

        assertFails(ErrorCode.SBOM_AMBIGUOUS, e -> {
            assertThat(e.getMessage()).contains(hostile).contains("lib.cdx.json");
            assertThat(e.hint()).isEqualTo("Pass the path of the SBOM to check, or - to read it from standard input.")
                    .doesNotContain(hostile).doesNotContain("lib.cdx.json");
        });
    }

    @Test
    void nothingFoundNamesThePatternsAndHowToMakeAnSbom() {
        assertFails(ErrorCode.SBOM_NOT_FOUND, e -> {
            assertThat(e.getMessage()).isEqualTo("No SBOM found in " + repo + ". " + LOOKED_FOR);
            assertThat(e.hint()).isEqualTo("Pass the SBOM's path, or - to read it from standard input. "
                    + SbomLoader.GENERATE_HINT);
            assertThat(e.hint()).contains("syft dir:. -o cyclonedx-json@1.6=bom.json");
        });
    }

    /**
     * Issue #9: for an MCP tool, - is a file name, not standard input. The caller words the hints; the not-found hint
     * still ends with how to make an SBOM.
     */
    @Test
    void theCallerWordsTheHints() throws IOException {
        SbomHints hints = TestSbomHints.TOOL;

        assertThatThrownBy(() -> SbomDiscovery.find(repo, hints)).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.hint()).isEqualTo(hints.none() + " " + SbomLoader.GENERATE_HINT));
        write("lib.cdx.json");
        write("app.cdx.json");
        assertThatThrownBy(() -> SbomDiscovery.find(repo, hints)).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.hint()).isEqualTo(hints.several()));
    }

    @Test
    void withoutHintsTheCommandLinesAreUsed() throws IOException {
        assertThat(SbomHints.COMMAND_LINE.several())
                .isEqualTo("Pass the path of the SBOM to check, or - to read it from standard input.");
        assertThat(SbomHints.COMMAND_LINE.none()).isEqualTo("Pass the SBOM's path, or - to read it from standard input.");
        write("lib.cdx.json");
        write("app.cdx.json");

        assertThatThrownBy(() -> SbomDiscovery.find(repo)).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.hint()).isEqualTo(SbomHints.COMMAND_LINE.several()));
    }

    @Test
    void aSymbolicLinkIsNeverPickedAndTheMessageNamesIt(@TempDir Path outside) throws IOException {
        Path secret = Files.writeString(outside.resolve("secret.json"), "{\"token\": \"not for the report\"}");
        link(repo.resolve("bom.json"), secret);

        assertFails(ErrorCode.SBOM_NOT_FOUND, e -> assertThat(e.getMessage()).isEqualTo("No SBOM found in " + repo
                + ". " + LOOKED_FOR + " Symbolic links are never used, so these were skipped: "
                + repo.resolve("bom.json") + "."));
    }

    @Test
    void aFileInALinkedFolderIsSkippedToo(@TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("bom.json"), "{}");
        link(repo.resolve("target"), outside);

        assertFails(ErrorCode.SBOM_NOT_FOUND, e -> assertThat(e.getMessage())
                .endsWith(" Symbolic links are never used, so these were skipped: " + repo.resolve("target/bom.json") + "."));
    }

    @Test
    void aSkippedLinkMakesNoAmbiguityAndTheNextMatchWins(@TempDir Path outside) throws IOException {
        Path secret = Files.writeString(outside.resolve("secret.json"), "{}");
        link(repo.resolve("bom.json"), secret);
        link(repo.resolve("app.cdx.json"), secret);
        Path lib = write("lib.cdx.json");

        assertThat(SbomDiscovery.find(repo)).isEqualTo(lib);
    }

    @Test
    void aFolderNamedLikeAnSbomIsNotOne() throws IOException {
        Files.createDirectories(repo.resolve("bom.json"));
        Files.createDirectories(repo.resolve("app.cdx.json"));
        Path xml = write("bom.xml");

        assertThat(SbomDiscovery.find(repo)).isEqualTo(xml);

        Files.delete(xml);
        // Only links are named; a folder is simply not an SBOM.
        assertFails(ErrorCode.SBOM_NOT_FOUND,
                e -> assertThat(e.getMessage()).isEqualTo("No SBOM found in " + repo + ". " + LOOKED_FOR));
    }

    @Test
    void theFoundPathIsNormalised() throws IOException {
        Path file = write("bom.json");
        Files.createDirectories(repo.resolve("sub"));

        assertThat(SbomDiscovery.find(repo.resolve("."))).isEqualTo(file);
        assertThat(SbomDiscovery.find(repo.resolve("sub").resolve(".."))).isEqualTo(file);
    }

    @Test
    void aRelativeRepoDirGivesARelativePath() throws IOException {
        // Surefire runs in the module folder (SourceHygieneTest relies on it too), so target/ is relative to it.
        Path target = Path.of("target");
        Assumptions.assumeTrue(Files.isDirectory(target), "the tests run in the module folder");
        Path relative = Files.createTempDirectory(target, "sbom-discovery-");
        try {
            Files.writeString(relative.resolve("bom.json"), "{}");

            Path found = SbomDiscovery.find(relative.resolve("."));

            assertThat(found.isAbsolute()).isFalse();
            assertThat(found).isEqualTo(relative.resolve("bom.json"));
        } finally {
            Files.deleteIfExists(relative.resolve("bom.json"));
            Files.deleteIfExists(relative);
        }
    }

    @Test
    void namesTheCurrentDirectoryInWords() {
        assertThat(SbomDiscovery.where(Path.of("."))).isEqualTo("the current directory");
        assertThat(SbomDiscovery.where(Path.of(""))).isEqualTo("the current directory");
        assertThat(SbomDiscovery.where(repo)).isEqualTo(repo.toString());
    }

    @Test
    void aDanglingLinkIsSkippedAndNamed() {
        link(repo.resolve("bom.json"), repo.resolve("gone.json"));

        assertFails(ErrorCode.SBOM_NOT_FOUND, e -> assertThat(e.getMessage())
                .endsWith(" Symbolic links are never used, so these were skipped: " + repo.resolve("bom.json") + "."));
    }
}
