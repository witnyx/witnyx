package com.witnyx.core.repo;

import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.abort;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

class ManifestIndexTest {

    private static final Purl LOG4J = Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
    private static final String DECLARES_LOG4J =
            "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId></dependency>";

    @TempDir
    Path repo;

    private void write(String path, String content) throws IOException {
        Path file = repo.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    private static void link(Path link, Path target) throws IOException {
        Files.createDirectories(link.getParent());
        try {
            Files.createSymbolicLink(link, target);
        } catch (UnsupportedOperationException | IOException e) {
            abort("symbolic links are not available here: " + e.getMessage());
        }
    }

    @Test
    void findsTheModuleThatDeclaresAMavenArtifact() throws IOException {
        write("pom.xml", "<project><modules><module>core</module></modules></project>");
        write("core/pom.xml", DECLARES_LOG4J);

        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("core/pom.xml");
    }

    @Test
    void readsGradleBuildFilesToo() throws IOException {
        write("app/build.gradle.kts", "dependencies { implementation(\"org.apache.logging.log4j:log4j-core:2.14.1\") }");

        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("app/build.gradle.kts");
    }

    @Test
    void matchesAScopedNpmPackageByItsFullName() throws IOException {
        write("package.json", "{\"name\": \"my-app\", \"dependencies\": {\"@scope/name\": \"^1.0.0\"}}");
        write("web/package.json", "{\"name\": \"web\", \"dependencies\": {\"@other/name\": \"^2.0.0\"}}");

        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:npm/%40scope/name@1.0.0")))
                .containsExactly("package.json");
    }

    @Test
    void comparesPythonNamesWithoutCase() throws IOException {
        write("requirements-dev.txt", "Django==4.2.7\npytest==8.0.0\n");
        write("pyproject.toml", "[project]\nname = \"my-app\"\n");

        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:pypi/django@4.2.7")))
                .containsExactly("requirements-dev.txt");
    }

    @Test
    void comparesPythonNamesTheWayPep503Does() throws IOException {
        write("requirements.txt", "zope.interface==6.1\ntyping_extensions>=4.8\n");
        write("pyproject.toml", "[project]\nname = \"my-app\"\n");

        // "-", "_" and "." are one separator, in any run (Plan 3A follow-up); without a match both root files
        // would be the fallback.
        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:pypi/zope-interface@6.1")))
                .containsExactly("requirements.txt");
        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:pypi/typing-extensions@4.8.0")))
                .containsExactly("requirements.txt");
        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:pypi/Zope__Interface@6.1")))
                .containsExactly("requirements.txt");
    }

    @Test
    void findsANuGetPackageInAProjectFile() throws IOException {
        write("src/App/App.csproj",
                "<ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" /></ItemGroup>");

        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:nuget/newtonsoft.json@13.0.1")))
                .containsExactly("src/App/App.csproj");
    }

    @Test
    void matchesAGoModuleByItsFullPath() throws IOException {
        write("go.mod", "module example.com/app\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n");

        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:golang/github.com/gin-gonic/gin@v1.9.1")))
                .containsExactly("go.mod");
    }

    @Test
    void fallsBackToTheRootManifestsForATransitiveDependency() throws IOException {
        write("pom.xml", "<project/>");
        write("build.gradle", "plugins { id 'java' }");
        write("core/pom.xml", "<project/>");

        assertThat(ManifestIndex.scan(repo)
                .filesFor(Purl.parse("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.0")))
                .containsExactly("build.gradle", "pom.xml");
    }

    @Test
    void skipsHiddenDependencyAndBuildOutputFolders() throws IOException {
        write("pom.xml", "<project/>");
        for (String folder : new String[] {".git", ".idea", "node_modules/lib", "target", "build", "dist", "out",
                "vendor", "venv", "__pycache__"}) {
            write(folder + "/pom.xml", DECLARES_LOG4J);
        }

        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("pom.xml");
    }

    @Test
    void looksAtMostFourFoldersDeep() throws IOException {
        write("a/b/c/d/pom.xml", DECLARES_LOG4J);
        write("a/b/c/d/e/pom.xml", DECLARES_LOG4J);

        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("a/b/c/d/pom.xml");
    }

    @Test
    void ignoresLinksToFilesAndFoldersOutsideTheRepository(@TempDir Path outside) throws IOException {
        write("pom.xml", "<project/>");
        Files.writeString(outside.resolve("pom.xml"), DECLARES_LOG4J);
        Files.createDirectories(outside.resolve("module"));
        Files.writeString(outside.resolve("module/pom.xml"), DECLARES_LOG4J);
        link(repo.resolve("linked/pom.xml"), outside.resolve("pom.xml"));
        link(repo.resolve("external"), outside.resolve("module"));

        // Neither link is read, so nothing mentions log4j-core and the root manifest is the fallback.
        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("pom.xml");
    }

    @Test
    void listsAtMostFivePathsShallowestFirst() throws IOException {
        write("pom.xml", DECLARES_LOG4J);
        for (int i = 6; i >= 1; i--) {
            write("m" + i + "/pom.xml", DECLARES_LOG4J);
        }

        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J))
                .containsExactly("pom.xml", "m1/pom.xml", "m2/pom.xml", "m3/pom.xml", "m4/pom.xml");
    }

    @Test
    void matchesWholeTokensOnly() throws IOException {
        write("pom.xml", "<project/>");
        write("core/pom.xml", "<artifactId>log4j-core-extra</artifactId>");

        // core/pom.xml mentions only log4j-core-extra, so the root manifest is the fallback.
        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("pom.xml");
        assertThat(ManifestIndex.mentions("<artifactId>log4j-core</artifactId>", "log4j-core", false)).isTrue();
        assertThat(ManifestIndex.mentions("org.apache.logging.log4j:log4j-core:2.14.1", "log4j-core", false)).isTrue();
        assertThat(ManifestIndex.mentions("log4j-core", "log4j-core", false)).isTrue();
        assertThat(ManifestIndex.mentions("<artifactId>log4j-core-extra</artifactId>", "log4j-core", false)).isFalse();
        assertThat(ManifestIndex.mentions("xlog4j-core", "log4j-core", false)).isFalse();
        assertThat(ManifestIndex.mentions("log4j-core.jar", "log4j-core", false)).isFalse();
        assertThat(ManifestIndex.mentions("LOG4J-CORE", "log4j-core", false)).isFalse();
        assertThat(ManifestIndex.mentions("LOG4J-CORE", "log4j-core", true)).isTrue();
        assertThat(ManifestIndex.mentions("anything", "", false)).isFalse();
    }

    @Test
    void skipsAnUnreadableFile() throws IOException {
        write("pom.xml", DECLARES_LOG4J);
        write("core/pom.xml", DECLARES_LOG4J);
        Path root = repo.resolve("pom.xml");
        try {
            Files.setPosixFilePermissions(root, Set.of());
        } catch (UnsupportedOperationException e) {
            abort("POSIX permissions are not available here");
        }
        try {
            assumeFalse(Files.isReadable(root), "this user can read any file");

            assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("core/pom.xml");
        } finally {
            Files.setPosixFilePermissions(root, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        }
    }

    @Test
    void stopsAfterTheEntryLimit() throws IOException {
        for (int i = 0; i < 20; i++) {
            write(String.format("m%02d/pom.xml", i), DECLARES_LOG4J);
        }

        // The default scan uses MAX_ENTRIES, far above these 40 entries, so it sees every file.
        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J))
                .isEqualTo(ManifestIndex.scan(repo, ManifestIndex.MAX_ENTRIES).filesFor(LOG4J)).hasSize(5);
        // Four entries are two folders and their two pom.xml files, whatever order the walk takes: the fifth
        // entry, a third folder, ends the walk.
        assertThat(ManifestIndex.scan(repo, 4).filesFor(LOG4J)).hasSize(2);
    }

    @Test
    void readsOnlyTheFirst256KiBOfAManifest() throws IOException {
        // The cap guards CI memory: a pull request can add a manifest of any size.
        write("pom.xml", "<project/>");
        // The declaration ends on the last byte that is read.
        write("inside/pom.xml", " ".repeat(ManifestIndex.MAX_BYTES - DECLARES_LOG4J.length()) + DECLARES_LOG4J);
        // The declaration starts on the first byte that is not read.
        write("outside/pom.xml", " ".repeat(ManifestIndex.MAX_BYTES) + DECLARES_LOG4J);

        assertThat(ManifestIndex.MAX_BYTES).isEqualTo(256 * 1024);
        assertThat(ManifestIndex.scan(repo).filesFor(LOG4J)).containsExactly("inside/pom.xml");
    }

    @Test
    void stopsReadingWhenTheTotalBudgetIsSpent() throws IOException {
        write("pom.xml", DECLARES_LOG4J);
        write("core/pom.xml", DECLARES_LOG4J);
        int oneFile = DECLARES_LOG4J.length(); // ASCII, so characters are bytes

        // With no budget nothing is read: no file matches by content, and the root manifest is still the fallback.
        assertThat(ManifestIndex.scan(repo, ManifestIndex.MAX_ENTRIES, 0).filesFor(LOG4J)).containsExactly("pom.xml");
        // A budget for one file reads the first file the walk meets, and only that one.
        assertThat(ManifestIndex.scan(repo, ManifestIndex.MAX_ENTRIES, oneFile).filesFor(LOG4J)).hasSize(1);
        // A budget for both reads both.
        assertThat(ManifestIndex.scan(repo, ManifestIndex.MAX_ENTRIES, 2L * oneFile).filesFor(LOG4J))
                .containsExactly("pom.xml", "core/pom.xml");
    }

    @Test
    void namesNoFilesForOtherPackageTypesOrAMissingRepository() throws IOException {
        write("pom.xml", DECLARES_LOG4J);

        assertThat(ManifestIndex.scan(repo).filesFor(Purl.parse("pkg:cargo/serde@1.0.0"))).isEmpty();
        assertThat(ManifestIndex.scan(repo).filesFor(null)).isEmpty();
        assertThat(ManifestIndex.scan(repo.resolve("missing")).filesFor(LOG4J)).isEmpty();
        assertThat(ManifestIndex.empty().filesFor(LOG4J)).isEmpty();
    }
}
