package com.witnyx.cli.upload;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The SBOM and the report of an upload (Plan U ruling 9, steps 6 and 7). */
class UploadInputsPayloadTest {

    private static final String ERROR_SCHEMA = "https://witnyx.dev/schemas/error/v1.json";

    @TempDir
    Path dir;

    private final List<String> notes = new ArrayList<>();

    private static String bom() {
        return """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                 "components":[
                  {"type":"library","name":"alpha","version":"1.0.0","purl":"pkg:maven/com.example/alpha@1.0.0"},
                  {"type":"library","name":"beta","version":"2.0.0","purl":"pkg:maven/com.example/beta@2.0.0"}]}
                """;
    }

    private Path sbomFile() throws IOException {
        return Files.writeString(dir.resolve("bom.json"), bom());
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static String sha256(String text) throws Exception {
        return sha256(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String report(String schema, String tool, String sbomSha) {
        return "{\n  \"schema\": " + schema + ",\n  \"tool\": " + tool + ",\n  \"sbom\": {\"path\": \"bom.json\", "
                + "\"sha256\": " + sbomSha + "},\n  \"verdict\": \"pass\"\n}\n";
    }

    private static String goodReport(String sbomSha) {
        return report("\"" + UploadRules.REPORT_SCHEMA + "\"", "{\"name\":\"witnyx\",\"version\":\"1.0\"}",
                "\"" + sbomSha + "\"");
    }

    private UploadFailure failure(Path sbom, Path report) {
        UploadFailure[] caught = new UploadFailure[1];
        assertThatThrownBy(() -> UploadInputs.payload(sbom, report, notes)).isInstanceOfSatisfying(
                UploadException.class, e -> caught[0] = e.failure());
        return caught[0];
    }

    private static boolean canMakeFifos(Path folder) {
        try {
            return makeFifo(folder.resolve("probe-fifo"));
        } catch (IOException | InterruptedException e) {
            return false;
        }
    }

    private static boolean makeFifo(Path path) throws IOException, InterruptedException {
        Process process = new ProcessBuilder("mkfifo", path.toString()).redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            return false;
        }
        return process.exitValue() == 0;
    }

    // The SBOM.

    @Test
    void noSbomIsASbomFailureThatSaysSbomIsRequired() {
        UploadFailure failure = failure(null, null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.SBOM);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo("--sbom is required");
        assertThat(failure.hint()).isEqualTo("Pass the SBOM file, for example --sbom bom.json.");
    }

    @Test
    void aMissingSbomIsNotFoundAndNamesThePathAsGiven() {
        Path missing = Path.of("no-such-bom.json");

        UploadFailure failure = failure(missing, null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.SBOM);
        assertThat(failure.code()).isEqualTo(ErrorCode.SBOM_NOT_FOUND);
        assertThat(failure.message()).isEqualTo("SBOM file not found: no-such-bom.json");
        assertThat(failure.hint()).isEqualTo(SbomLoader.GENERATE_HINT);
        assertThat(failure.retryable()).isFalse();
    }

    @Test
    void aFolderIsNotARegularFile() {
        UploadFailure failure = failure(dir, null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.SBOM);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo(dir + " is not a regular file");
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void aPipeIsRefusedWithoutBlocking() throws Exception {
        Assumptions.assumeTrue(canMakeFifos(dir), "FIFOs are not supported here");
        Path fifo = dir.resolve("bom-fifo");
        assertThat(makeFifo(fifo)).isTrue();

        UploadFailure failure = failure(fifo, null);

        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo(fifo + " is not a regular file");
    }

    @Test
    void aLinkToARegularFileIsFollowed() throws Exception {
        Path target = sbomFile();
        Path link = dir.resolve("link.json");
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }

        UploadPayload payload = UploadInputs.payload(link, null, notes);

        assertThat(payload.sbomPath()).isEqualTo(link.toString());
        assertThat(payload.componentCount()).isEqualTo(2);
    }

    @Test
    void aFileOverTheCapIsRefusedWithTheCapInTheMessage() throws IOException {
        Path big = dir.resolve("big.json");
        try (RandomAccessFile file = new RandomAccessFile(big.toFile(), "rw")) {
            file.setLength((long) UploadRules.SBOM_CAP + 1);
        }

        UploadFailure failure = failure(big, null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.SBOM);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo(big + " is larger than the service's cap of 50 MiB");
    }

    @Test
    void aFileOfExactlyTheCapIsNotRefusedForItsSize() throws IOException {
        Path exact = dir.resolve("exact.json");
        try (RandomAccessFile file = new RandomAccessFile(exact.toFile(), "rw")) {
            file.setLength(UploadRules.SBOM_CAP);
        }

        UploadFailure failure = failure(exact, null);

        // It is all zero bytes, so it fails parsing: the size check let it through.
        assertThat(failure.message()).doesNotContain("larger than");
        assertThat(failure.code()).isEqualTo(ErrorCode.SBOM_PARSE);
    }

    @Test
    void anSbomTheLoaderRefusesFailsWithTheLoadersCodeMessageAndHint() throws IOException {
        Path notJson = Files.writeString(dir.resolve("a.json"), "this is not json");
        Path unsupported = Files.writeString(dir.resolve("b.json"), "{\"hello\":1}");
        Path empty = Files.writeString(dir.resolve("c.json"),
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[]}");

        UploadFailure parse = failure(notJson, null);
        UploadFailure other = failure(unsupported, null);
        UploadFailure none = failure(empty, null);

        assertThat(parse.reason()).isEqualTo(UploadFailure.Reason.SBOM);
        assertThat(parse.code()).isEqualTo(ErrorCode.SBOM_PARSE);
        assertThat(parse.message()).startsWith(notJson + " is not valid JSON");
        assertThat(parse.hint()).isEqualTo("Check that the file is a complete CycloneDX or SPDX JSON document.");
        assertThat(other.code()).isEqualTo(ErrorCode.SBOM_UNSUPPORTED);
        assertThat(other.message()).isEqualTo(unsupported + " is neither CycloneDX nor SPDX JSON.");
        assertThat(none.code()).isEqualTo(ErrorCode.SBOM_EMPTY);
        assertThat(none.message()).isEqualTo(empty + " lists no components.");
    }

    @Test
    void anEmptyFileIsAParseFailure() throws IOException {
        Path empty = Files.write(dir.resolve("empty.json"), new byte[0]);

        UploadFailure failure = failure(empty, null);

        assertThat(failure.code()).isEqualTo(ErrorCode.SBOM_PARSE);
        assertThat(failure.message()).isEqualTo(empty + " is empty.");
    }

    @Test
    void aCycloneDxSbomGivesItsBytesShaFormatAndComponentCount() throws Exception {
        Path file = sbomFile();
        Sbom expected = new SbomLoader().load(file);

        UploadPayload payload = UploadInputs.payload(file, null, notes);

        assertThat(payload.sbomPath()).isEqualTo(file.toString());
        assertThat(payload.sbom()).isEqualTo(Files.readAllBytes(file));
        assertThat(payload.sbomSha256()).isEqualTo(expected.sha256()).isEqualTo(sha256(bom()));
        assertThat(payload.sbomFormat()).isEqualTo("cyclonedx");
        assertThat(payload.componentCount()).isEqualTo(2);
        assertThat(payload.reportPath()).isNull();
        assertThat(payload.report()).isNull();
        assertThat(payload.reportSha256()).isNull();
        assertThat(payload.reportLeftOut()).isNull();
        assertThat(notes).isEmpty();
    }

    @Test
    void anSpdxSbomIsReportedAsSpdx() {
        Path file = TestResources.copyTo("/sboms/spdx-2.3-github.json", dir, "spdx.json");
        Sbom expected = new SbomLoader().load(file);

        UploadPayload payload = UploadInputs.payload(file, null, notes);

        assertThat(payload.sbomFormat()).isEqualTo("spdx");
        assertThat(payload.sbomSha256()).isEqualTo(expected.sha256());
        assertThat(payload.componentCount()).isEqualTo(expected.components().size());
    }

    @Test
    void anXmlCycloneDxSbomIsAccepted() {
        Path file = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.xml", dir, "bom.xml");

        UploadPayload payload = UploadInputs.payload(file, null, notes);

        assertThat(payload.sbomFormat()).isEqualTo("cyclonedx");
        assertThat(payload.componentCount()).isEqualTo(new SbomLoader().load(file).components().size());
    }

    // The report.

    private UploadPayload withReport(byte[] reportBytes) throws IOException {
        Path sbom = sbomFile();
        Path report = Files.write(dir.resolve("report.json"), reportBytes);
        return UploadInputs.payload(sbom, report, notes);
    }

    private UploadPayload withReport(String reportText) throws IOException {
        return withReport(reportText.getBytes(StandardCharsets.UTF_8));
    }

    private void assertLeftOut(UploadPayload payload, String reason) {
        String path = dir.resolve("report.json").toString();
        assertThat(payload.reportPath()).isEqualTo(path);
        assertThat(payload.report()).isNull();
        assertThat(payload.reportSha256()).isNull();
        assertThat(payload.reportLeftOut()).isEqualTo(path + " " + reason);
        assertThat(notes).containsExactly("The report was left out of the upload: " + path + " " + reason
                + ". The SBOM is uploaded without it.");
        // The SBOM is still ready to go.
        assertThat(payload.sbomFormat()).isEqualTo("cyclonedx");
        assertThat(payload.componentCount()).isEqualTo(2);
    }

    @Test
    void aGoodReportIsSentUnchangedWithItsOwnSha() throws Exception {
        String text = goodReport(sha256(bom()));
        Path sbom = sbomFile();
        Path report = Files.writeString(dir.resolve("report.json"), text);

        UploadPayload payload = UploadInputs.payload(sbom, report, notes);

        assertThat(payload.reportPath()).isEqualTo(report.toString());
        assertThat(payload.report()).isEqualTo(text.getBytes(StandardCharsets.UTF_8));
        assertThat(payload.reportSha256()).isEqualTo(sha256(text));
        assertThat(payload.reportLeftOut()).isNull();
        assertThat(notes).isEmpty();
    }

    @Test
    void aGoodReportWithAByteOrderMarkAndOtherMembersIsStillGood() throws Exception {
        byte[] json = goodReport(sha256(bom())).getBytes(StandardCharsets.UTF_8);
        byte[] bytes = new byte[json.length + 3];
        bytes[0] = (byte) 0xEF;
        bytes[1] = (byte) 0xBB;
        bytes[2] = (byte) 0xBF;
        System.arraycopy(json, 0, bytes, 3, json.length);

        UploadPayload payload = withReport(bytes);

        assertThat(payload.report()).isEqualTo(bytes);
        assertThat(notes).isEmpty();
    }

    @Test
    void aMissingReportIsLeftOutNotFailed() throws IOException {
        Path sbom = sbomFile();
        Path missing = dir.resolve("report.json");

        UploadPayload payload = UploadInputs.payload(sbom, missing, notes);

        assertLeftOut(payload, "was not found");
    }

    @Test
    void aFolderAsTheReportIsLeftOut() throws IOException {
        Path sbom = sbomFile();
        Path folder = Files.createDirectory(dir.resolve("report.json"));

        UploadPayload payload = UploadInputs.payload(sbom, folder, notes);

        assertLeftOut(payload, "is not a regular file");
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void aPipeAsTheReportIsLeftOutWithoutBlocking() throws Exception {
        Assumptions.assumeTrue(canMakeFifos(dir), "FIFOs are not supported here");
        Path sbom = sbomFile();
        Path fifo = dir.resolve("report.json");
        assertThat(makeFifo(fifo)).isTrue();

        UploadPayload payload = UploadInputs.payload(sbom, fifo, notes);

        assertLeftOut(payload, "is not a regular file");
    }

    @Test
    void aReportOverTheCapIsLeftOutAndOneOfExactlyTheCapIsNot() throws IOException {
        Path sbom = sbomFile();
        Path report = dir.resolve("report.json");
        try (RandomAccessFile file = new RandomAccessFile(report.toFile(), "rw")) {
            file.setLength((long) UploadRules.REPORT_CAP + 1);
        }
        assertLeftOut(UploadInputs.payload(sbom, report, notes), "is larger than the service's cap of 8 MiB");

        notes.clear();
        try (RandomAccessFile file = new RandomAccessFile(report.toFile(), "rw")) {
            file.setLength(UploadRules.REPORT_CAP);
        }
        // All zero bytes: refused for what they are, not for their size.
        assertLeftOut(UploadInputs.payload(sbom, report, notes), "is not UTF-8 JSON");
    }

    static Stream<Arguments> reportsTheServiceWouldRefuse() throws Exception {
        String sha = new String(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(bom().getBytes(StandardCharsets.UTF_8))));
        String schema = "\"" + UploadRules.REPORT_SCHEMA + "\"";
        String tool = "{\"name\":\"witnyx\"}";
        String quotedSha = "\"" + sha + "\"";
        String other = "\"" + "0".repeat(64) + "\"";
        return Stream.of(
                Arguments.of("first byte 0xFE", new byte[] {(byte) 0xFE, (byte) 0xFF, '{', '}'},
                        "is not UTF-8 JSON"),
                Arguments.of("first byte 0xFF", new byte[] {(byte) 0xFF, (byte) 0xFE, 0, 0},
                        "is not UTF-8 JSON"),
                Arguments.of("a zero byte among the first four", new byte[] {'{', 0, '}', ' ', ' '},
                        "is not UTF-8 JSON"),
                Arguments.of("a zero byte first", new byte[] {0, '{', '}'}, "is not UTF-8 JSON"),
                Arguments.of("not JSON", "this is not json".getBytes(StandardCharsets.UTF_8),
                        "is not valid JSON"),
                Arguments.of("cut off", "{\"schema\":".getBytes(StandardCharsets.UTF_8), "is not valid JSON"),
                Arguments.of("empty", new byte[0], "is not valid JSON"),
                Arguments.of("white space only", "  \n ".getBytes(StandardCharsets.UTF_8), "is not valid JSON"),
                Arguments.of("trailing content", "{} {}".getBytes(StandardCharsets.UTF_8),
                        "has content after the JSON document"),
                Arguments.of("a second object after a good report",
                        (goodReport(sha) + "{}").getBytes(StandardCharsets.UTF_8),
                        "has content after the JSON document"),
                Arguments.of("trailing text that is not JSON",
                        (goodReport(sha) + "garbage").getBytes(StandardCharsets.UTF_8), "is not valid JSON"),
                Arguments.of("duplicate member at the root", "{\"a\":1,\"a\":2}".getBytes(StandardCharsets.UTF_8),
                        "has a member twice"),
                Arguments.of("duplicate member nested", ("{\"schema\":" + schema + ",\"tool\":" + tool
                        + ",\"sbom\":{\"sha256\":" + quotedSha + "},\"x\":{\"y\":[{\"a\":1,\"a\":2}]}}")
                        .getBytes(StandardCharsets.UTF_8), "has a member twice"),
                Arguments.of("duplicate tool name", ("{\"schema\":" + schema
                        + ",\"tool\":{\"name\":\"witnyx\",\"name\":\"witnyx\"},\"sbom\":{\"sha256\":"
                        + quotedSha + "}}").getBytes(StandardCharsets.UTF_8), "has a member twice"),
                Arguments.of("an array", "[]".getBytes(StandardCharsets.UTF_8), "is not a JSON object"),
                Arguments.of("a string", "\"report\"".getBytes(StandardCharsets.UTF_8), "is not a JSON object"),
                Arguments.of("null", "null".getBytes(StandardCharsets.UTF_8), "is not a JSON object"),
                Arguments.of("no schema", ("{\"tool\":" + tool + ",\"sbom\":{\"sha256\":" + quotedSha + "}}")
                        .getBytes(StandardCharsets.UTF_8), "has no schema member that is a string"),
                Arguments.of("schema not a string", report("5", tool, quotedSha).getBytes(StandardCharsets.UTF_8),
                        "has no schema member that is a string"),
                Arguments.of("schema null", report("null", tool, quotedSha).getBytes(StandardCharsets.UTF_8),
                        "has no schema member that is a string"),
                Arguments.of("another schema", report("\"https://witnyx.dev/schemas/report/v2.json\"", tool,
                        quotedSha).getBytes(StandardCharsets.UTF_8),
                        "is not a report v1: its schema is not " + UploadRules.REPORT_SCHEMA),
                Arguments.of("the old identifier", report("\"https://witnyx.com/schemas/report/v1.json\"",
                        tool, quotedSha).getBytes(StandardCharsets.UTF_8),
                        "is not a report v1: its schema is not " + UploadRules.REPORT_SCHEMA),
                Arguments.of("the error document", report("\"" + ERROR_SCHEMA + "\"", tool, quotedSha)
                        .getBytes(StandardCharsets.UTF_8), "is the error document of a check that could not run"),
                Arguments.of("no tool", ("{\"schema\":" + schema + ",\"sbom\":{\"sha256\":" + quotedSha + "}}")
                        .getBytes(StandardCharsets.UTF_8),
                        "was not written by witnyx: tool.name is not \"witnyx\""),
                Arguments.of("tool not an object", report(schema, "\"witnyx\"", quotedSha)
                        .getBytes(StandardCharsets.UTF_8),
                        "was not written by witnyx: tool.name is not \"witnyx\""),
                Arguments.of("another tool", report(schema, "{\"name\":\"other\"}", quotedSha)
                        .getBytes(StandardCharsets.UTF_8),
                        "was not written by witnyx: tool.name is not \"witnyx\""),
                Arguments.of("tool name not a string", report(schema, "{\"name\":1}", quotedSha)
                        .getBytes(StandardCharsets.UTF_8),
                        "was not written by witnyx: tool.name is not \"witnyx\""),
                Arguments.of("no sbom", ("{\"schema\":" + schema + ",\"tool\":" + tool + "}")
                        .getBytes(StandardCharsets.UTF_8), "has no sbom.sha256 member that is a string"),
                Arguments.of("sha not a string", report(schema, tool, "12").getBytes(StandardCharsets.UTF_8),
                        "has no sbom.sha256 member that is a string"),
                Arguments.of("another SBOM", report(schema, tool, other).getBytes(StandardCharsets.UTF_8),
                        "was written for a different SBOM: its sbom.sha256 differs"),
                Arguments.of("sha in upper case", report(schema, tool, "\"" + sha.toUpperCase() + "\"")
                        .getBytes(StandardCharsets.UTF_8),
                        "was written for a different SBOM: its sbom.sha256 differs"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("reportsTheServiceWouldRefuse")
    void aReportTheServiceWouldRefuseIsLeftOutWithOneNoteAndNeverFailsTheRun(String name, byte[] bytes,
                                                                            String reason) throws IOException {
        UploadPayload payload = withReport(bytes);

        assertLeftOut(payload, reason);
    }

    @Test
    void theReportPathInTheNoteAndTheReasonIsAsGiven() throws IOException {
        Path sbom = sbomFile();
        Path relative = Path.of("no-such-report.json");

        UploadPayload payload = UploadInputs.payload(sbom, relative, notes);

        assertThat(payload.reportPath()).isEqualTo("no-such-report.json");
        assertThat(payload.reportLeftOut()).isEqualTo("no-such-report.json was not found");
    }

    @Test
    void aReportProblemDoesNotHideAnSbomProblem() throws IOException {
        Path report = Files.writeString(dir.resolve("report.json"), "{}");

        UploadFailure failure = failure(dir.resolve("missing.json"), report);

        assertThat(failure.code()).isEqualTo(ErrorCode.SBOM_NOT_FOUND);
        assertThat(notes).isEmpty();
    }
}
