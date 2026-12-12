package com.witnyx.core.sbom;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.TestResources;
import com.witnyx.core.testing.TestSbomHints;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SbomLoaderTest {

    private final SbomLoader loader = new SbomLoader();

    @TempDir
    Path dir;

    @Test
    void loadsCycloneDxFromAFileAndRecordsItsHash() {
        Path file = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        Sbom sbom = loader.load(file);

        assertThat(sbom.format()).isEqualTo(SbomFormat.CYCLONEDX);
        assertThat(sbom.sha256()).hasSize(64).matches("[0-9a-f]+");
    }

    @Test
    void loadsSpdx() {
        byte[] bytes = TestResources.text("/sboms/spdx-2.3-github.json").getBytes(StandardCharsets.UTF_8);

        assertThat(loader.load(bytes, "sbom.spdx.json").format()).isEqualTo(SbomFormat.SPDX);
    }

    @Test
    void reportsAMissingFile() {
        assertCode(() -> loader.load(dir.resolve("nope.json")), ErrorCode.SBOM_NOT_FOUND);
    }

    @Test
    void loadsCycloneDxXml() {
        Sbom sbom = loader.load(TestResources.text("/sboms/cyclonedx-1.6-minimal.xml").getBytes(StandardCharsets.UTF_8),
                "bom.xml");

        assertThat(sbom.format()).isEqualTo(SbomFormat.CYCLONEDX);
        assertThat(sbom.components()).hasSize(3);
    }

    @Test
    void loadsXmlAfterAByteOrderMark() {
        String xml = "\uFEFF" + TestResources.text("/sboms/cyclonedx-1.4-tools.xml");

        assertThat(loader.load(xml.getBytes(StandardCharsets.UTF_8), "bom.xml").components()).hasSize(1);
    }

    @Test
    void rejectsAnXmlBomWithoutComponents() {
        assertCode(() -> load("<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components/></bom>"),
                ErrorCode.SBOM_EMPTY);
    }

    @Test
    void rejectsInvalidJson() {
        assertCode(() -> load("{not json"), ErrorCode.SBOM_PARSE);
    }

    @Test
    void rejectsJsonThatIsNotAnSbom() {
        assertCode(() -> load("{\"hello\": 1}"), ErrorCode.SBOM_UNSUPPORTED);
    }

    @Test
    void rejectsSpdx3ForNow() {
        assertCode(() -> load("{\"spdxVersion\": \"SPDX-3.0\"}"), ErrorCode.SBOM_UNSUPPORTED);
    }

    @Test
    void rejectsAnSbomWithoutComponents() {
        assertCode(() -> load("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"components\": []}"),
                ErrorCode.SBOM_EMPTY);
    }

    @Test
    void explainsAPathThatIsNotAReadableFile() {
        assertThatThrownBy(() -> loader.load(dir))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.hint()).contains("readable");
                });
    }

    @Test
    void readsJsonAfterAByteOrderMark() {
        assertThat(load("\uFEFF{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"name\":\"a\"}]}")
                .components()).hasSize(1);
    }

    @Test
    void recordsTheSha256OfTheFileBytes() {
        Sbom sbom = load("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"name\":\"a\"}]}");

        assertThat(sbom.sha256()).isEqualTo("1439cfcbdf7ab612dc9b143625f31c1d6fab42779f235301b1fe416368dcd8ca");
    }

    @Test
    void acceptsSpdx22AndRejectsOlderSpdx() {
        String spdx22 = "{\"spdxVersion\":\"SPDX-2.2\",\"packages\":[{\"SPDXID\":\"SPDXRef-a\",\"name\":\"a\"}]}";

        assertThat(load(spdx22).format()).isEqualTo(SbomFormat.SPDX);
        assertCode(() -> load(spdx22.replace("SPDX-2.2", "SPDX-2.1")), ErrorCode.SBOM_UNSUPPORTED);
    }

    private Sbom load(String content) {
        return loader.load(content.getBytes(StandardCharsets.UTF_8), "test.json");
    }

    private static void assertCode(ThrowingCallable call, ErrorCode code) {
        assertThatThrownBy(call).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.code()).isEqualTo(code));
    }

    @Test
    void anEmptyInputSaysSo() {
        byte[] byteOrderMarkAndSpace = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, ' ', '\n'};
        for (byte[] empty : List.of(new byte[0], " \n\t\r\n".getBytes(StandardCharsets.UTF_8), byteOrderMarkAndSpace)) {
            assertThatThrownBy(() -> loader.load(empty, "standard input"))
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                        assertThat(e.getMessage()).isEqualTo("standard input is empty.");
                        assertThat(e.hint())
                                .isEqualTo("Check that the SBOM is written completely before Witnyx reads it.");
                    });
        }
    }

    @Test
    void anEmptyFileSaysSoToo() throws IOException {
        Path file = Files.writeString(dir.resolve("bom.json"), "");

        assertThatThrownBy(() -> loader.load(file)).hasMessage(file + " is empty.");
    }

    /** Creates a symbolic link, or skips the test where the file system cannot (Windows without the privilege). */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    /** Asserts that a found SBOM at {@code file} in {@code repo} is not read, and why. */
    private void assertNotRead(Path repo, Path file, String why) {
        assertThatThrownBy(() -> loader.loadFromRepository(repo, file))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_NOT_FOUND);
                    assertThat(e.getMessage()).isEqualTo(file + " " + why + ", so it was not read.");
                    assertThat(e.hint()).isEqualTo("A found SBOM is read only when it is a regular file inside the "
                            + "repository. Pass the SBOM's path, or - to read it from standard input.");
                    assertThat(e.getMessage() + e.hint()).doesNotContain("s3cr3t");
                });
    }

    @Test
    void aFoundSbomInsideTheRepositoryLoads() {
        Path file = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        Sbom sbom = loader.loadFromRepository(dir, file);

        assertThat(sbom.components()).isNotEmpty();
        assertThat(sbom.sha256()).isEqualTo(loader.load(file).sha256());
    }

    @Test
    void aFoundSbomBelowAFolderLinkedOutsideTheRepositoryIsNotRead(@TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("bom.json"), "s3cr3t-token");
        link(dir.resolve("target"), outside);

        assertNotRead(dir, dir.resolve("target/bom.json"), "resolves outside the repository");
    }

    @Test
    void aFoundSbomThatIsALinkOutsideTheRepositoryIsNotRead(@TempDir Path outside) throws IOException {
        Path secret = Files.writeString(outside.resolve("secret.json"), "s3cr3t-token");
        link(dir.resolve("bom.json"), secret);

        assertNotRead(dir, dir.resolve("bom.json"), "resolves outside the repository");
    }

    @Test
    void aPathTheOperatorNamesIsFollowedThroughALink(@TempDir Path outside) {
        Path real = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", outside, "bom.json");
        link(dir.resolve("named.json"), real);

        assertThat(loader.load(dir.resolve("named.json")).components()).isNotEmpty();
    }

    @Test
    void aFoundPathThatIsNotARegularFileIsNotRead() throws IOException {
        Files.createDirectories(dir.resolve("bom.json"));

        assertNotRead(dir, dir.resolve("bom.json"), "is not a regular file");
    }

    @Test
    void aFoundSbomThatIsGoneIsNotFound() {
        Path file = dir.resolve("bom.json");

        assertThatThrownBy(() -> loader.loadFromRepository(dir, file))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_NOT_FOUND);
                    assertThat(e.getMessage()).isEqualTo("SBOM file not found: " + file);
                });
    }

    @Test
    void findsXmlAfterMoreThan512BytesOfLeadingWhitespace() {
        // Audit 2026-12-02: the format was read from the first 512 bytes only, so XML after more white space than
        // that was taken for broken JSON.
        String xml = TestResources.text("/sboms/cyclonedx-1.6-minimal.xml").replaceFirst("^<\\?xml[^>]*>\\s*", "");
        int expected = loader.load(xml.getBytes(StandardCharsets.UTF_8), "bom.xml").components().size();

        Sbom sbom = loader.load(("\n".repeat(600) + xml).getBytes(StandardCharsets.UTF_8), "bom.xml");

        assertThat(sbom.components()).hasSize(expected);
    }

    @Test
    void aJsonParseErrorNamesTheLineAndColumnButNoTextFromTheFile() {
        // A file that is not an SBOM, such as a token file, must not have its first word repeated in the error: an
        // agent that can name files through the MCP server could read secrets that way (audit 2026-12-02).
        assertThatThrownBy(() -> load("ghp_FAKEtoken0123456789"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.getMessage()).isEqualTo("test.json is not valid JSON: see line 1, column 1.");
                });
        assertThatThrownBy(() -> load("{\n  \"bomFormat\": secret-value\n}"))
                .hasMessageStartingWith("test.json is not valid JSON: see line 2, column ")
                .hasMessageNotContaining("secret");
    }

    @Test
    void aFoundSbomLargerThanTheLimitIsNotRead() throws IOException {
        Path file = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        long size = Files.size(file);

        assertThat(new SbomLoader(size).loadFromRepository(dir, file).components()).isNotEmpty();
        assertThatThrownBy(() -> new SbomLoader(size - 1).loadFromRepository(dir, file))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.getMessage()).isEqualTo(file + " is larger than " + (size - 1)
                            + " bytes, so it was not read.");
                    assertThat(e.hint()).isEqualTo("Witnyx reads at most " + (size - 1) + " bytes of an SBOM it "
                            + "finds itself. Pass the SBOM's path, or - to read it from standard input.");
                });
    }

    /** Issue #9: the caller words the hint for a found SBOM that is not read, as an MCP tool does. */
    @Test
    void theCallerWordsTheHintsForAnSbomThatIsNotRead() throws IOException {
        Path file = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        long size = Files.size(file);
        Path folder = Files.createDirectories(dir.resolve("folder.cdx.json"));
        SbomLoader tool = new SbomLoader(size - 1, TestSbomHints.TOOL);

        assertThatThrownBy(() -> tool.loadFromRepository(dir, file)).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.hint()).isEqualTo("At most " + (size - 1) + " bytes."));
        assertThatThrownBy(() -> tool.loadFromRepository(dir, folder)).isInstanceOfSatisfying(WitnyxException.class,
                e -> {
                    assertThat(e.getMessage()).isEqualTo(folder + " is not a regular file, so it was not read.");
                    assertThat(e.hint()).isEqualTo("Only a regular file.");
                });
        assertThat(SbomHints.COMMAND_LINE.notRead()).isEqualTo("A found SBOM is read only when it is a regular file "
                + "inside the repository. Pass the SBOM's path, or - to read it from standard input.");
    }

    @Test
    void aPathTheOperatorNamesHasNoSizeLimit() {
        Path file = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(new SbomLoader(1).load(file).components()).isNotEmpty();
    }

    @Test
    void foundSbomsAreLimitedTo256MiB() {
        assertThat(SbomLoader.MAX_FOUND_BYTES).isEqualTo(256L * 1024 * 1024);
    }
}
