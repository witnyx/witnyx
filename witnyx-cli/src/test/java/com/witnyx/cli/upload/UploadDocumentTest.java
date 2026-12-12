package com.witnyx.cli.upload;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.cli.upload.UploadClient.Receipt;
import com.witnyx.cli.upload.UploadFailure.Reason;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The upload document and its schema, upload-v1.json (Plan U ruling 12): every document the command can write
 * validates, the members come in the ruling's order, and the schema refuses what the ruling rules out.
 */
class UploadDocumentTest {

    private static final String RESOURCE = Schemas.resource("upload");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String KEY = "wxk_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";
    private static final URI ENDPOINT = URI.create("http://127.0.0.1:8080/api/v1/deploys");
    private static final String SBOM_SHA256 = "ab".repeat(32);
    private static final String REPORT_SHA256 = "cd".repeat(32);
    private static final String DEPLOY = "0b6f5c2e-6f7d-4d21-9a3c-1f2e3d4c5b6a";
    private static final String SERVICE = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    private static final String COMMIT = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39";

    private static final UploadTarget TARGET = new UploadTarget(KEY, "production", "deploy", COMMIT, "GITHUB_SHA");
    private static final UploadTarget NO_COMMIT = new UploadTarget(KEY, "staging", "release", null, null);
    private static final UploadPayload SBOM_ONLY = new UploadPayload("bom.json", new byte[] {'{', '}'}, SBOM_SHA256,
            "cyclonedx", 2, null, null, null, null);
    private static final UploadPayload WITH_REPORT = new UploadPayload("bom.json", new byte[] {'{', '}'},
            SBOM_SHA256, "spdx", 120, "report.json", new byte[] {'{', '}'}, REPORT_SHA256, null);
    private static final UploadPayload LEFT_OUT = new UploadPayload("bom.json", new byte[] {'{', '}'}, SBOM_SHA256,
            "cyclonedx", 2, "report.json", null, null, "report.json was not found");
    private static final Receipt RECEIPT =
            new Receipt(DEPLOY, SERVICE, "2026-11-16T10:00:01.234Z", 42, "ef".repeat(32), SBOM_SHA256, 1);

    /** The document as agent mode prints it, after checking it against upload-v1.json. */
    private static JsonNode valid(UploadDocument document) throws IOException {
        String json = JsonOutput.write(document.toJson(), true);
        SchemaAssert.assertValid(RESOURCE, json);
        return MAPPER.readTree(json);
    }

    private static List<String> members(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }

    private static UploadFailure failure(Reason reason, ErrorCode code) {
        return new UploadFailure(reason, code, "It failed.", "Do this.", false, null, null, null);
    }

    @Test
    void anUploadWithEveryMemberWritesThemInTheRulingsOrder() throws IOException {
        JsonNode document = valid(new UploadDocument().notes(List.of("A note.")).gaps(1, 0).uploaded(RECEIPT)
                .payload(WITH_REPORT).target(TARGET).endpoint(ENDPOINT));

        assertThat(members(document)).containsExactly("schema", "status", "exitCode", "endpoint", "environment",
                "event", "commit", "commitSource", "sbom", "report", "receipt", "gapsSent", "gapsPending", "notes");
        assertThat(document.path("schema").asText()).isEqualTo(UploadDocument.SCHEMA);
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.path("exitCode").asInt()).isZero();
        assertThat(document.path("endpoint").asText()).isEqualTo("http://127.0.0.1:8080/api/v1/deploys");
        assertThat(document.path("environment").asText()).isEqualTo("production");
        assertThat(document.path("event").asText()).isEqualTo("deploy");
        assertThat(document.path("commit").asText()).isEqualTo(COMMIT);
        assertThat(document.path("commitSource").asText()).isEqualTo("GITHUB_SHA");
        assertThat(members(document.path("sbom"))).containsExactly("path", "sha256", "format", "componentCount");
        assertThat(document.path("sbom").path("format").asText()).isEqualTo("spdx");
        assertThat(document.path("sbom").path("componentCount").asInt()).isEqualTo(120);
        assertThat(members(document.path("report"))).containsExactly("path", "sha256");
        assertThat(document.path("report").path("sha256").asText()).isEqualTo(REPORT_SHA256);
        assertThat(members(document.path("receipt"))).containsExactly("deploy", "service", "receivedAt",
                "evidenceSeq", "evidenceHash", "gapsRecorded");
        assertThat(document.path("receipt").path("evidenceSeq").asLong()).isEqualTo(42);
        assertThat(document.path("gapsSent").asInt()).isEqualTo(1);
        assertThat(document.path("gapsPending").asInt()).isZero();
        assertThat(document.path("notes")).hasSize(1);
    }

    @Test
    void anUploadWhoseAnswerCouldNotBeReadHasNoReceipt() throws IOException {
        JsonNode document = valid(new UploadDocument().endpoint(ENDPOINT).target(NO_COMMIT).payload(SBOM_ONLY)
                .uploaded(null));

        assertThat(members(document)).containsExactly("schema", "status", "exitCode", "endpoint", "environment",
                "event", "sbom", "gapsSent", "notes");
        assertThat(document.path("event").asText()).isEqualTo("release");
        assertThat(document.path("gapsSent").asInt()).isZero();
        assertThat(document.path("notes")).isEmpty();
    }

    @Test
    void aReportLeftOutHoldsItsPathAndTheWholeReason() throws IOException {
        JsonNode document = valid(new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(LEFT_OUT)
                .uploaded(RECEIPT).gaps(0, 0));

        assertThat(document.has("report")).isFalse();
        assertThat(members(document.path("reportLeftOut"))).containsExactly("path", "reason");
        assertThat(document.path("reportLeftOut").path("path").asText()).isEqualTo("report.json");
        assertThat(document.path("reportLeftOut").path("reason").asText()).isEqualTo("report.json was not found");
    }

    static Stream<Arguments> everyFailure() {
        return Stream.of(
                Arguments.of(Reason.NO_SERVER, ErrorCode.CONFIG, null, null, null),
                Arguments.of(Reason.NO_KEY, ErrorCode.CONFIG, null, null, null),
                Arguments.of(Reason.BAD_INPUT, ErrorCode.CONFIG, null, null, null),
                Arguments.of(Reason.SBOM, ErrorCode.CONFIG, null, null, null),
                Arguments.of(Reason.SBOM, ErrorCode.SBOM_NOT_FOUND, null, null, null),
                Arguments.of(Reason.SBOM, ErrorCode.SBOM_PARSE, null, null, null),
                Arguments.of(Reason.SBOM, ErrorCode.SBOM_UNSUPPORTED, null, null, null),
                Arguments.of(Reason.SBOM, ErrorCode.SBOM_EMPTY, null, null, null),
                Arguments.of(Reason.NETWORK, ErrorCode.UPLOAD, null, null, null),
                Arguments.of(Reason.TLS, ErrorCode.UPLOAD, null, null, null),
                Arguments.of(Reason.TIMEOUT, ErrorCode.UPLOAD, null, null, null),
                Arguments.of(Reason.RATE_LIMITED, ErrorCode.UPLOAD, 429, "rate_limited", null),
                Arguments.of(Reason.REJECTED, ErrorCode.UPLOAD, 401, "unauthorized", null),
                Arguments.of(Reason.REJECTED, ErrorCode.UPLOAD, 400, "metadata_invalid", "gaps[0].reason"),
                Arguments.of(Reason.HTTP_STATUS, ErrorCode.UPLOAD, 503, null, null),
                Arguments.of(Reason.HTTP_STATUS, ErrorCode.UPLOAD, 500, "internal", null),
                Arguments.of(Reason.INTERNAL, ErrorCode.INTERNAL, null, null, null));
    }

    @ParameterizedTest
    @MethodSource("everyFailure")
    void everyFailureTheCommandCanReportValidates(Reason reason, ErrorCode code, Integer status, String serviceCode,
                                                  String field) throws IOException {
        UploadFailure failure = new UploadFailure(reason, code, "It failed.", "Do this.", status != null, status,
                serviceCode, field);

        for (int exitCode : new int[] {0, 2}) {
            JsonNode document = valid(new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(SBOM_ONLY)
                    .gaps(0, 1).notUploaded(failure, exitCode, reason.gapReason() != null));

            assertThat(document.path("status").asText()).isEqualTo("not_uploaded");
            assertThat(document.path("exitCode").asInt()).isEqualTo(exitCode);
            JsonNode written = document.path("failure");
            assertThat(written.path("reason").asText()).isEqualTo(reason.wire());
            assertThat(written.path("code").asText()).isEqualTo(code.id());
            assertThat(written.has("httpStatus")).isEqualTo(status != null);
            assertThat(written.has("serviceCode")).isEqualTo(serviceCode != null);
            assertThat(written.has("serviceField")).isEqualTo(field != null);
            assertThat(document.path("failureRemembered").asBoolean()).isEqualTo(reason.gapReason() != null);
            assertThat(members(document)).endsWith("failure", "gapsSent", "gapsPending", "failureRemembered",
                    "notes");
        }
    }

    @Test
    void aFailureFromTheServiceWritesItsMembersInOrder() throws IOException {
        UploadFailure refused = new UploadFailure(Reason.REJECTED, ErrorCode.UPLOAD,
                "127.0.0.1:8080 answered HTTP 400.", "Upgrade.", false, 400, "metadata_invalid", "gaps[3].reason");

        JsonNode failure = valid(new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(SBOM_ONLY)
                .gaps(4, 4).notUploaded(refused, 2, true)).path("failure");

        assertThat(members(failure)).containsExactly("reason", "code", "message", "hint", "retryable", "httpStatus",
                "serviceCode", "serviceField");
        assertThat(failure.path("httpStatus").asInt()).isEqualTo(400);
        assertThat(failure.path("serviceField").asText()).isEqualTo("gaps[3].reason");
    }

    @Test
    void aFailureBeforeAnythingWasKnownHasOnlyTheRequiredMembers() throws IOException {
        UploadFailure badTimeout = new UploadFailure(Reason.BAD_INPUT, ErrorCode.CONFIG,
                "--timeout must be at least 1 second.", null, false, null, null, null);

        JsonNode document = valid(new UploadDocument().notUploaded(badTimeout, 0, false));

        assertThat(members(document)).containsExactly("schema", "status", "exitCode", "failure", "gapsSent",
                "failureRemembered", "notes");
        assertThat(members(document.path("failure"))).containsExactly("reason", "code", "message", "retryable");
        assertThat(document.path("failureRemembered").asBoolean()).isFalse();
    }

    @Test
    void theKeyIsNeverWritten() {
        String json = JsonOutput.write(new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(WITH_REPORT)
                .uploaded(RECEIPT).toJson(), true);

        assertThat(json).doesNotContain(KEY).doesNotContain("wxk_");
    }

    @Test
    void outsideTextIsEscapedToAscii() throws IOException {
        String path = "bom" + (char) 0x1B + "[31m" + (char) 0x9B + (char) 0x202E + ".json";
        UploadPayload hostile = new UploadPayload(path, new byte[] {'{', '}'}, SBOM_SHA256, "cyclonedx", 2, null,
                null, null, null);

        UploadDocument document = new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(hostile)
                .notes(List.of("A note about " + path + ".")).uploaded(null);
        String json = JsonOutput.write(document.toJson(), true);

        assertThat(json.chars()).allMatch(c -> c < 0x80);
        assertThat(valid(document).path("sbom").path("path").asText()).isEqualTo(path);
    }

    @Test
    void thereIsNoDocumentWithoutAnOutcome() {
        UploadDocument document = new UploadDocument().endpoint(ENDPOINT);

        assertThatThrownBy(document::toJson).isInstanceOf(IllegalStateException.class)
                .hasMessage("the outcome is not set: call uploaded or notUploaded first");
    }

    @Test
    void refusesAnExitCodeOtherThanZeroOrTwoAndANegativeCount() {
        UploadFailure failure = failure(Reason.NETWORK, ErrorCode.UPLOAD);

        assertThatThrownBy(() -> new UploadDocument().notUploaded(failure, 1, true))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new UploadDocument().gaps(-1, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new UploadDocument().gaps(0, -1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new UploadDocument().notUploaded(null, 0, false))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void theLastOutcomeSetIsTheOneWritten() throws IOException {
        JsonNode document = valid(new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(SBOM_ONLY)
                .notUploaded(failure(Reason.NETWORK, ErrorCode.UPLOAD), 2, true).uploaded(RECEIPT));

        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.has("failure")).isFalse();
        assertThat(document.has("failureRemembered")).isFalse();
        assertThat(document.path("exitCode").asInt()).isZero();
    }

    @Test
    void theSchemaIsDraft202012WithItsVersionedId() throws IOException {
        JsonNode schema = MAPPER.readTree(Schemas.get("upload"));

        assertThat(schema.path("$schema").asText()).isEqualTo("https://json-schema.org/draft/2020-12/schema");
        assertThat(schema.path("$id").asText()).isEqualTo(UploadDocument.SCHEMA);
        assertThat(schema.path("properties").path("schema").path("const").asText()).isEqualTo(UploadDocument.SCHEMA);
    }

    @Test
    void theSchemaIsClosedAtEveryLevel() throws IOException {
        List<String> open = new ArrayList<>();
        walk(MAPPER.readTree(Schemas.get("upload")), "", open);

        assertThat(open).isEmpty();
    }

    /** Collects the path of every object schema (one with properties) that does not set additionalProperties false. */
    private static void walk(JsonNode node, String at, List<String> open) {
        if (node.isObject()) {
            if (node.has("properties") && !(node.path("additionalProperties").isBoolean()
                    && !node.path("additionalProperties").asBoolean()) && !isCondition(at)) {
                open.add(at);
            }
            node.fields().forEachRemaining(entry -> walk(entry.getValue(), at + "/" + entry.getKey(), open));
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                walk(node.get(i), at + "/" + i, open);
            }
        }
    }

    /** if, then and else only narrow an object schema that is closed already. */
    private static boolean isCondition(String at) {
        return at.endsWith("/if") || at.endsWith("/then") || at.endsWith("/else");
    }

    @Test
    void theSchemaListsEveryReasonInTheEnumsOrderAndEveryCodeTheCommandUses() throws IOException {
        JsonNode failure = MAPPER.readTree(Schemas.get("upload")).path("properties").path("failure");
        List<String> reasons = new ArrayList<>();
        failure.path("properties").path("reason").path("enum").forEach(node -> reasons.add(node.asText()));
        List<String> codes = new ArrayList<>();
        failure.path("properties").path("code").path("enum").forEach(node -> codes.add(node.asText()));

        assertThat(reasons).containsExactlyElementsOf(Arrays.stream(Reason.values()).map(Reason::wire).toList());
        assertThat(codes).containsExactly("WX-CONFIG", "WX-SBOM-NOT-FOUND", "WX-SBOM-PARSE", "WX-SBOM-UNSUPPORTED",
                "WX-SBOM-EMPTY", "WX-UPLOAD", "WX-INTERNAL");
    }

    static Stream<Arguments> brokenDocuments() {
        return Stream.<Arguments>of(
                broken("an unknown member", root -> root.put("key", "x")),
                broken("an unknown member in sbom", root -> ((ObjectNode) root.path("sbom")).put("bytes", 2)),
                broken("an unknown member in receipt", root -> ((ObjectNode) root.path("receipt")).put("x", 1)),
                broken("a null member", root -> root.putNull("commit")),
                broken("a failure on an upload", root -> root.set("failure", MAPPER.createObjectNode()
                        .put("reason", "network").put("code", "WX-UPLOAD").put("message", "m")
                        .put("retryable", true))),
                broken("failureRemembered on an upload", root -> root.put("failureRemembered", false)),
                broken("exit code 2 on an upload", root -> root.put("exitCode", 2)),
                broken("exit code 1", root -> root.put("exitCode", 1)),
                broken("an upload without its SBOM", root -> root.remove("sbom")),
                broken("a report and a report left out", root -> root.set("reportLeftOut",
                        MAPPER.createObjectNode().put("path", "r.json").put("reason", "r.json was not found"))),
                broken("a commit without its source", root -> root.remove("commitSource")),
                broken("a source without its commit", root -> root.remove("commit")),
                broken("an upper-case commit", root -> root.put("commit", COMMIT.toUpperCase())),
                broken("a deploy that is not a UUID", root -> ((ObjectNode) root.path("receipt")).put("deploy", "1")),
                broken("an evidence entry 0", root -> ((ObjectNode) root.path("receipt")).put("evidenceSeq", 0)),
                broken("more than 100 gaps sent", root -> root.put("gapsSent", 101)),
                broken("notes that are not strings", root -> ((ArrayNode) root.path("notes")).add(3)),
                broken("an endpoint with another path", root -> root.put("endpoint", "http://127.0.0.1:8080/x")),
                broken("an endpoint with user information",
                        root -> root.put("endpoint", "http://user@127.0.0.1:8080/api/v1/deploys")));
    }

    private static Arguments broken(String what, Consumer<ObjectNode> change) {
        return Arguments.of(what, change);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("brokenDocuments")
    void theSchemaRefusesAnUploadDocumentWith(String what, Consumer<ObjectNode> change) {
        ObjectNode document = new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(WITH_REPORT)
                .gaps(1, 0).notes(List.of("A note.")).uploaded(RECEIPT).toJson();
        change.accept(document);

        assertThat(SchemaAssert.problems(RESOURCE, document)).as(what).isNotEmpty();
    }

    static Stream<Arguments> brokenFailures() {
        return Stream.<Arguments>of(
                broken("no failure", root -> root.remove("failure")),
                broken("no failureRemembered", root -> root.remove("failureRemembered")),
                broken("a receipt", root -> root.set("receipt", MAPPER.createObjectNode().put("deploy", DEPLOY)
                        .put("service", SERVICE).put("receivedAt", "2026-11-16T10:00:01.234Z").put("evidenceSeq", 1)
                        .put("evidenceHash", SBOM_SHA256).put("gapsRecorded", 0))),
                broken("no_server with WX-UPLOAD",
                        root -> ((ObjectNode) root.path("failure")).put("reason", "no_server")),
                broken("an unknown reason", root -> ((ObjectNode) root.path("failure")).put("reason", "report")),
                broken("network with WX-CONFIG", root -> ((ObjectNode) root.path("failure")).put("code", "WX-CONFIG")),
                broken("an unknown code", root -> ((ObjectNode) root.path("failure")).put("code", "WX-NET-OSV")),
                broken("an empty message", root -> ((ObjectNode) root.path("failure")).put("message", "")),
                broken("an unknown member in failure", root -> ((ObjectNode) root.path("failure")).put("x", 1)),
                broken("a service field with a space",
                        root -> ((ObjectNode) root.path("failure")).put("serviceField", "gaps 0")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("brokenFailures")
    void theSchemaRefusesAFailedUploadDocumentWith(String what, Consumer<ObjectNode> change) {
        ObjectNode document = new UploadDocument().endpoint(ENDPOINT).target(TARGET).payload(SBOM_ONLY).gaps(0, 1)
                .notUploaded(failure(Reason.NETWORK, ErrorCode.UPLOAD), 0, true).toJson();
        assertThat(SchemaAssert.problems(RESOURCE, document)).isEmpty();
        change.accept(document);

        assertThat(SchemaAssert.problems(RESOURCE, document)).as(what).isNotEmpty();
    }
}
