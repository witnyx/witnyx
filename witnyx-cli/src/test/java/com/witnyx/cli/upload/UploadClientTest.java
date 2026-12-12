package com.witnyx.cli.upload;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.cli.upload.UploadClient.NotRecorded;
import com.witnyx.cli.upload.UploadClient.Outcome;
import com.witnyx.cli.upload.UploadClient.Receipt;
import com.witnyx.cli.upload.UploadClient.Recorded;
import com.witnyx.cli.upload.UploadFailure.Reason;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.testing.MutableClock;
import com.witnyx.core.testing.StubHttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.math.BigInteger;
import java.net.Authenticator;
import java.net.ConnectException;
import java.net.CookieHandler;
import java.net.InetAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.SplittableRandom;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The client of the upload contract (version 1): the request, the attempts and the waits between them, and how the
 * service's answers are read (Plan U rulings 4, 7, 8 and 18). Every server is on loopback, and every wait is recorded
 * and moves the test's clock instead of sleeping.
 */
class UploadClientTest {

    /** A key of the service's format: {@code wxk_} and 43 base64url characters. */
    private static final String KEY = "wxk_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";
    private static final String PREFIX = "wxk_AbCdEfGh";
    private static final String DEPLOY = "0b6f5c2e-6f7d-4d21-9a3c-1f2e3d4c5b6a";
    private static final String SERVICE = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    private static final String EVIDENCE_HASH = "a1".repeat(32);
    private static final String SBOM_SHA256 = "b2".repeat(32);
    private static final String REPORT_SHA256 = "c3".repeat(32);

    /** The contract's 201 example, with its placeholders filled in. */
    private static final String RECEIPT = """
            {
              "uploadVersion": 1,
              "deploy": "%s",
              "service": "%s",
              "receivedAt": "2026-11-16T10:00:01.234Z",
              "evidence": {"seq": 42, "hash": "%s"},
              "sbom": {"sha256": "%s", "format": "cyclonedx", "components": 120, "componentsWithPurl": 118},
              "report": {"sha256": "%s"},
              "gapsRecorded": 0
            }""".formatted(DEPLOY, SERVICE, EVIDENCE_HASH, SBOM_SHA256, REPORT_SHA256);
    private static final Receipt READ =
            new Receipt(DEPLOY, SERVICE, "2026-11-16T10:00:01.234Z", 42, EVIDENCE_HASH, SBOM_SHA256, 0);

    private static final byte[] METADATA =
            "{\"uploadVersion\":1,\"environment\":\"production\",\"event\":\"deploy\"}".getBytes(US_ASCII);
    private static final byte[] SBOM = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"}".getBytes(US_ASCII);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String RATE_HINT = "The service limits uploads: 60 an hour for each key, and only a few at a"
            + " time. Upload again later; if the service names an unknown or revoked key, check WITNYX_API_KEY.";
    private static final String UPGRADE_HINT =
            "The service refused what this version of witnyx sent; upgrade witnyx if a newer version exists.";
    private static final String MAYBE_RECORDED_HINT =
            "The service or a proxy in front of it failed; the service may have recorded the upload anyway.";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-18T10:00:00Z"));
    private final List<Duration> waits = new ArrayList<>();
    private StubHttpServer server;
    private URI endpoint;

    @BeforeEach
    void startServer() throws IOException {
        server = StubHttpServer.start();
        endpoint = UploadClient.endpoint(server.baseUri());
    }

    @AfterEach
    void stopServer() {
        server.close();
    }

    /** The test's sleeper: it records the wait and moves the clock by it. */
    private void recordWait(Duration wait) {
        waits.add(wait);
        clock.advance(wait);
    }

    private UploadClient client(URI to) {
        return UploadClient.create("1.2.3", this::recordWait, to);
    }

    private Deadline fiveMinutes() {
        return Deadline.after(Duration.ofMinutes(5), clock);
    }

    private static MultipartBody body(byte[] sbom) {
        return MultipartBody.of(METADATA, sbom, null, new SplittableRandom(7));
    }

    /** One upload by a client of its own, closed afterwards, as the command does. */
    private Outcome send(URI to, String key, MultipartBody body, Deadline deadline) {
        try (UploadClient client = client(to)) {
            return client.send(to, key, body, deadline);
        }
    }

    private Outcome send(URI to) {
        return send(to, KEY, body(SBOM), fiveMinutes());
    }

    private Outcome send() {
        return send(endpoint);
    }

    /** The proxy setting of the client {@code create} builds for {@code url}. */
    private Optional<ProxySelector> proxy(String url) {
        try (UploadClient client = client(URI.create(url))) {
            return client.httpClient().proxy();
        }
    }

    private String host() {
        return "127.0.0.1:" + endpoint.getPort();
    }

    private void answer(int status, String body) {
        server.on("POST", UploadClient.PATH, status, body);
    }

    private void answer(int status, String body, Map<String, String> headers) {
        server.on("POST", UploadClient.PATH, status, body, headers);
    }

    /** The contract's error answer; a null {@code field} is written as null, as the service writes it. */
    private static String error(String code, String message, String field) {
        ObjectNode root = MAPPER.createObjectNode();
        ObjectNode error = root.putObject("error");
        error.put("code", code).put("message", message);
        if (field == null) {
            error.putNull("field");
        } else {
            error.put("field", field);
        }
        return root.toString();
    }

    /** The contract's 201 example, changed by {@code change}. */
    private static String receipt(Consumer<ObjectNode> change) {
        try {
            ObjectNode root = (ObjectNode) MAPPER.readTree(RECEIPT);
            change.accept(root);
            return root.toString();
        } catch (JsonProcessingException e) {
            throw new AssertionError(e);
        }
    }

    private static ObjectNode member(ObjectNode root, String name) {
        return (ObjectNode) root.get(name);
    }

    /** {@code json} and spaces after it, {@code size} bytes in all: the same JSON value. */
    private static String padded(String json, int size) {
        return json + " ".repeat(size - json.getBytes(UTF_8).length);
    }

    /** A loopback port that nothing listens on. */
    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    /**
     * The failure of an outcome that was not recorded, after the checks every failure shares: {@code WX-UPLOAD}, the
     * number of attempts, and neither the key nor its part after the prefix in any field.
     */
    private static UploadFailure notRecorded(Outcome outcome, int attempts) {
        assertThat(outcome).isInstanceOf(NotRecorded.class);
        NotRecorded notRecorded = (NotRecorded) outcome;
        assertThat(notRecorded.attempts()).isEqualTo(attempts);
        UploadFailure failure = notRecorded.failure();
        assertThat(failure.code()).isEqualTo(ErrorCode.UPLOAD);
        // A record's toString holds every one of its fields.
        assertThat(failure.toString()).doesNotContain(KEY).doesNotContain(KEY.substring(PREFIX.length()));
        return failure;
    }

    // The endpoint and the client

    @ParameterizedTest
    @CsvSource({
            "https://app.witnyx.dev, https://app.witnyx.dev/api/v1/deploys",
            "http://127.0.0.1:5000/, http://127.0.0.1:5000/api/v1/deploys",
            "http://[::1]:5000, http://[::1]:5000/api/v1/deploys",
            "http://localhost:5000/other?q=1, http://localhost:5000/api/v1/deploys"})
    void theEndpointIsTheBasesSchemeAndAuthorityFollowedByThePath(String base, String expected) {
        assertThat(UploadClient.endpoint(URI.create(base))).hasToString(expected);
    }

    @Test
    void theAnswerCapAndTheAttemptsAreTheContracts() {
        assertThat(UploadClient.ANSWER_CAP).isEqualTo(64 * 1024);
        assertThat(UploadClient.MAX_ATTEMPTS).isEqualTo(3);
    }

    @ParameterizedTest
    @ValueSource(strings = {"app.witnyx.dev", "mailto:upload@example.com"})
    void aBaseWithoutASchemeOrAHostHasNoEndpoint(String base) {
        assertThatThrownBy(() -> UploadClient.endpoint(URI.create(base)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The service's address needs a scheme and a host.");
    }

    @ParameterizedTest
    @CsvSource({
            "https://app.witnyx.dev/api/v1/deploys, app.witnyx.dev",
            "https://app.witnyx.dev:8443/api/v1/deploys, app.witnyx.dev:8443",
            "http://127.0.0.1:5000/api/v1/deploys, 127.0.0.1:5000",
            "http://[::1]:5000/api/v1/deploys, [::1]:5000"})
    void messagesNameTheHostAndThePortWhenTheUrlGivesOne(String url, String host) {
        assertThat(UploadClient.host(URI.create(url))).isEqualTo(host);
    }

    @Test
    void theCommandsClientSpeaksHttp11FollowsNoRedirectAndConnectsWithinTenSeconds() {
        try (UploadClient client = client(UploadClient.endpoint(URI.create("https://witnyx.example.com")))) {
            HttpClient http = client.httpClient();

            assertThat(http.version()).isEqualTo(HttpClient.Version.HTTP_1_1);
            assertThat(http.followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
            assertThat(http.connectTimeout()).contains(Duration.ofSeconds(10));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:5000/api/v1/deploys", "http://127.9.9.9/api/v1/deploys",
            "http://localhost:5000/api/v1/deploys", "http://LOCALHOST/api/v1/deploys",
            "http://[::1]:5000/api/v1/deploys"})
    void aLoopbackEndpointIsReachedWithoutAProxy(String url) {
        assertThat(proxy(url)).contains(HttpClient.Builder.NO_PROXY);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.witnyx.dev/api/v1/deploys", "http://localhost.example.com/api/v1/deploys",
            "http://10.0.0.1/api/v1/deploys", "http://[fe80::1]/api/v1/deploys"})
    void anyOtherEndpointIsReachedThroughTheJdksDefaultProxySelector(String url) {
        // No proxy of its own: the client then uses ProxySelector.getDefault(), as the feeds of check do.
        assertThat(proxy(url)).isEmpty();
    }

    @Test
    void creatingTheClientClearsTheDebugPropertiesThatWouldPrintTheKey() {
        List<String> properties = List.of("jdk.httpclient.HttpClient.log", "jdk.internal.httpclient.debug",
                "javax.net.debug", "jdk.internal.httpclient.disableHostnameVerification");
        try {
            properties.forEach(property -> System.setProperty(property, "all"));

            try (UploadClient client = client(endpoint)) {
                assertThat(client.httpClient().version()).isEqualTo(HttpClient.Version.HTTP_1_1);
                for (String property : properties) {
                    assertThat(System.getProperty(property)).as(property).isNull();
                }
            }
        } finally {
            properties.forEach(System::clearProperty);
        }
    }

    // The request

    @Test
    void sendsOnePostWithTheKeyTheContractsHeadersAndTheBodyUnchanged() {
        answer(201, RECEIPT);
        MultipartBody body = MultipartBody.of(METADATA, SBOM,
                "{\"schema\":\"https://witnyx.dev/schemas/report/v1.json\"}".getBytes(US_ASCII),
                new SplittableRandom(7));

        Outcome outcome = send(endpoint, KEY, body, fiveMinutes());

        assertThat(outcome).isEqualTo(new Recorded(READ, 1));
        assertThat(server.requests()).hasSize(1);
        StubHttpServer.Recorded request = server.requests().getFirst();
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.path()).isEqualTo("/api/v1/deploys");
        assertThat(request.headers()).containsOnlyKeys("Accept", "Authorization", "Content-length", "Content-type",
                "Expect", "Host", "User-agent");
        // The JDK writes the expectation as 100-Continue; its value is case-insensitive (RFC 9110, section 10.1.1).
        assertThat(request.headers().get("Expect")).singleElement()
                .satisfies(value -> assertThat(value).isEqualToIgnoringCase("100-continue"));
        assertThat(request.headers().get("Authorization")).containsExactly("Bearer " + KEY);
        assertThat(request.headers().get("Content-type")).containsExactly(body.contentType());
        assertThat(request.headers().get("Accept")).containsExactly("application/json");
        assertThat(request.headers().get("User-agent")).containsExactly("witnyx/1.2.3 (+https://witnyx.dev)");
        assertThat(request.headers().get("Content-length")).containsExactly(String.valueOf(body.length()));
        assertThat(request.body().getBytes(UTF_8)).isEqualTo(body.toByteArray());
    }

    @Test
    void everyAttemptSendsTheWholeBodyAgain() {
        answer(429, error("rate_limited", "over the hourly limit", null), Map.of("Retry-After", "0"));
        answer(201, RECEIPT);
        MultipartBody body = body(SBOM);

        Outcome outcome = send(endpoint, KEY, body, fiveMinutes());

        assertThat(outcome).isEqualTo(new Recorded(READ, 2));
        assertThat(server.requests()).extracting(request -> request.body().getBytes(UTF_8))
                .containsExactly(body.toByteArray(), body.toByteArray());
    }

    static Stream<String> keysThatCannotBeSent() {
        return Stream.of("", "wxk_with space", "wxk_with\ttab", "wxk_" + "x".repeat(253),
                "wxk_" + (char) 0xE9);
    }

    @ParameterizedTest
    @MethodSource("keysThatCannotBeSent")
    void aKeyThatCannotBeAHeaderIsRefusedBeforeAnythingIsSent(String key) {
        assertThatThrownBy(() -> send(endpoint, key, body(SBOM), fiveMinutes()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The key is not 1 to 256 printable ASCII characters.");
        assertThat(server.requests()).isEmpty();
    }

    // The receipt (ruling 8)

    @Test
    void theContractsExampleAnswerBecomesTheReceipt() {
        answer(201, RECEIPT);

        assertThat(send()).isEqualTo(new Recorded(READ, 1));
    }

    static Stream<Arguments> receiptsWithMembersTheCliDoesNotUse() {
        return Stream.of(
                Arguments.of("report null", receipt(root -> root.putNull("report"))),
                Arguments.of("no report", receipt(root -> root.remove("report"))),
                Arguments.of("an unknown member", receipt(root -> root.putObject("chain").put("head", 42))),
                Arguments.of("an unknown member in evidence", receipt(root -> member(root, "evidence").put("x", 1))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("receiptsWithMembersTheCliDoesNotUse")
    void aReceiptIsReadWhateverTheMembersTheCliDoesNotUse(String change, String answer) {
        answer(201, answer);

        assertThat(send()).isEqualTo(new Recorded(READ, 1));
    }

    static Stream<Arguments> answersThatAreNotAReceipt() {
        return Stream.of(
                Arguments.of("uploadVersion 2", receipt(root -> root.put("uploadVersion", 2))),
                Arguments.of("uploadVersion as a string", receipt(root -> root.put("uploadVersion", "1"))),
                Arguments.of("uploadVersion as a fraction", receipt(root -> root.put("uploadVersion", 1.0))),
                Arguments.of("no uploadVersion", receipt(root -> root.remove("uploadVersion"))),
                Arguments.of("no deploy", receipt(root -> root.remove("deploy"))),
                Arguments.of("deploy in capitals",
                        receipt(root -> root.put("deploy", DEPLOY.toUpperCase(Locale.ROOT)))),
                Arguments.of("service not a UUID", receipt(root -> root.put("service", "not-a-uuid"))),
                Arguments.of("service as a number", receipt(root -> root.put("service", 7))),
                Arguments.of("receivedAt without Z",
                        receipt(root -> root.put("receivedAt", "2026-11-16T10:00:01.234"))),
                Arguments.of("receivedAt on no day", receipt(root -> root.put("receivedAt", "2026-13-45T10:00:01Z"))),
                Arguments.of("no evidence", receipt(root -> root.remove("evidence"))),
                Arguments.of("evidence as a string", receipt(root -> root.put("evidence", "42"))),
                Arguments.of("evidence.seq 0", receipt(root -> member(root, "evidence").put("seq", 0))),
                Arguments.of("evidence.seq as a string", receipt(root -> member(root, "evidence").put("seq", "42"))),
                Arguments.of("evidence.seq as a fraction", receipt(root -> member(root, "evidence").put("seq", 4.2))),
                Arguments.of("evidence.seq beyond a long", receipt(root -> member(root, "evidence")
                        .put("seq", new BigInteger("99999999999999999999")))),
                Arguments.of("evidence.hash in capitals", receipt(root -> member(root, "evidence")
                        .put("hash", EVIDENCE_HASH.toUpperCase(Locale.ROOT)))),
                Arguments.of("evidence.hash of 63 characters", receipt(root -> member(root, "evidence")
                        .put("hash", EVIDENCE_HASH.substring(1)))),
                Arguments.of("no sbom.sha256", receipt(root -> member(root, "sbom").remove("sha256"))),
                Arguments.of("sbom.sha256 null", receipt(root -> member(root, "sbom").putNull("sha256"))),
                Arguments.of("gapsRecorded -1", receipt(root -> root.put("gapsRecorded", -1))),
                Arguments.of("gapsRecorded beyond an int", receipt(root -> root.put("gapsRecorded", 3_000_000_000L))),
                Arguments.of("no gapsRecorded", receipt(root -> root.remove("gapsRecorded"))),
                Arguments.of("a duplicate member",
                        RECEIPT.replace("\"service\"", "\"deploy\": \"" + DEPLOY + "\", \"service\"")),
                Arguments.of("a second value after the object", RECEIPT + " {}"),
                Arguments.of("an array", "[" + RECEIPT + "]"),
                Arguments.of("not JSON", "<html><body>Created</body></html>"),
                Arguments.of("no body", ""));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("answersThatAreNotAReceipt")
    void a201WhoseAnswerIsNotAReceiptIsRecordedWithoutOne(String change, String answer) {
        answer(201, answer);

        assertThat(send()).isEqualTo(new Recorded(null, 1));
    }

    // The size of an answer and its status line (ruling 7, "Answers")

    @Test
    void aReceiptExactlyAsLargeAsTheCapIsRead() {
        answer(201, padded(RECEIPT, UploadClient.ANSWER_CAP));

        assertThat(send()).isEqualTo(new Recorded(READ, 1));
    }

    @Test
    void a201AnswerOverTheCapIsRecordedWithoutAReceipt() {
        answer(201, padded(RECEIPT, UploadClient.ANSWER_CAP + 1));

        assertThat(send()).isEqualTo(new Recorded(null, 1));
    }

    @Test
    void anErrorAnswerOverTheCapCountsForItsStatusOnly() {
        answer(400, padded(error("metadata_invalid", "environment is not valid", "environment"),
                UploadClient.ANSWER_CAP + 1));

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure).isEqualTo(new UploadFailure(Reason.REJECTED, ErrorCode.UPLOAD,
                host() + " answered HTTP 400.", UPGRADE_HINT, false, 400, null, null));
    }

    @Test
    void a201WhoseBodyNeverEndsIsRecordedWithoutAReceipt() throws IOException {
        try (RawHttpServer raw = RawHttpServer.start(RawHttpServer::createdThenStall)) {
            URI to = UploadClient.endpoint(raw.baseUri());
            // A real clock: the attempt runs out of time while the client waits for the rest of the body.
            Deadline deadline = Deadline.after(Duration.ofMillis(300), Clock.systemUTC());

            assertThat(send(to, KEY, body(SBOM), deadline)).isEqualTo(new Recorded(null, 1));
            assertThat(raw.connections()).isEqualTo(1);
        }
    }

    @Test
    void a201WhoseBodyBreaksOffIsRecordedWithoutAReceipt() throws IOException {
        try (RawHttpServer raw = RawHttpServer.start(RawHttpServer::createdThenBreakOff)) {
            assertThat(send(UploadClient.endpoint(raw.baseUri()))).isEqualTo(new Recorded(null, 1));
            assertThat(raw.connections()).isEqualTo(1);
        }
    }

    // Retries and waits (ruling 7)

    @Test
    void aConnectionThatIsNeverMadeIsTriedThreeTimesAfterWaitsOfOneAndTwoSeconds() throws IOException {
        URI to = UploadClient.endpoint(URI.create("http://127.0.0.1:" + closedPort()));
        String host = "127.0.0.1:" + to.getPort();

        UploadFailure failure = notRecorded(send(to), 3);

        assertThat(waits).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2));
        assertThat(failure).isEqualTo(new UploadFailure(Reason.NETWORK, ErrorCode.UPLOAD,
                "Could not connect to " + host + ".", "Check that this machine can reach " + host + ".", true, null,
                null, null));
    }

    @Test
    void aConnectTimeoutIsAConnectionNeverMadeAndIsRetried() {
        FailingHttpClient http = new FailingHttpClient(new HttpConnectTimeoutException("HTTP connect timed out"));
        URI to = URI.create("https://app.witnyx.dev/api/v1/deploys");

        Outcome outcome;
        try (UploadClient client = new UploadClient(http, "witnyx/test", this::recordWait)) {
            outcome = client.send(to, KEY, body(SBOM), fiveMinutes());
        }

        assertThat(http.calls).isEqualTo(3);
        assertThat(waits).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2));
        assertThat(notRecorded(outcome, 3)).isEqualTo(new UploadFailure(Reason.NETWORK, ErrorCode.UPLOAD,
                "Could not connect to app.witnyx.dev.", "Check that this machine can reach app.witnyx.dev.",
                true, null, null, null));
    }

    @Test
    void aFailureThatIsNotAnIoErrorIsThrownForTheCommandToReport() {
        IllegalStateException bug = new IllegalStateException("a bug");
        FailingHttpClient http = new FailingHttpClient(bug);
        URI to = URI.create("https://app.witnyx.dev/api/v1/deploys");
        try (UploadClient client = new UploadClient(http, "witnyx/test", this::recordWait)) {
            assertThatThrownBy(() -> client.send(to, KEY, body(SBOM), fiveMinutes()))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("The upload to app.witnyx.dev failed unexpectedly.")
                    .hasCause(bug);
        }
        assertThat(http.calls).isEqualTo(1);
        assertThat(waits).isEmpty();
    }

    @Test
    void closingTheUploadClientClosesItsHttpClientOnce() {
        FailingHttpClient http = new FailingHttpClient(new ConnectException("Connection refused"));
        UploadClient client = new UploadClient(http, "witnyx/test", this::recordWait);

        client.close();
        client.close();

        assertThat(http.closes).isEqualTo(1);
    }

    @Test
    void theClientOfCreateIsTerminatedOnceClosed() {
        UploadClient client = client(endpoint);
        HttpClient http = client.httpClient();

        try (client) {
            assertThat(http.isTerminated()).isFalse();
        }

        assertThat(http.isTerminated()).isTrue();
    }

    /** A client whose every request fails at once with {@code failure}, for failures loopback cannot stage. */
    private static final class FailingHttpClient extends HttpClient {

        private final Throwable failure;
        private int calls;
        private int closes;

        FailingHttpClient(Throwable failure) {
            this.failure = failure;
        }

        @Override
        public void close() {
            closes++;
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
                                                                HttpResponse.BodyHandler<T> handler) {
            calls++;
            return CompletableFuture.failedFuture(failure);
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
                                                                HttpResponse.BodyHandler<T> handler,
                                                                HttpResponse.PushPromiseHandler<T> promises) {
            return sendAsync(request, handler);
        }

        @Override
        public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<CookieHandler> cookieHandler() {
            return Optional.empty();
        }

        @Override
        public Optional<Duration> connectTimeout() {
            return Optional.empty();
        }

        @Override
        public Redirect followRedirects() {
            return Redirect.NEVER;
        }

        @Override
        public Optional<ProxySelector> proxy() {
            return Optional.empty();
        }

        @Override
        public SSLContext sslContext() {
            return null;
        }

        @Override
        public SSLParameters sslParameters() {
            return null;
        }

        @Override
        public Optional<Authenticator> authenticator() {
            return Optional.empty();
        }

        @Override
        public Version version() {
            return Version.HTTP_1_1;
        }

        @Override
        public Optional<Executor> executor() {
            return Optional.empty();
        }
    }

    @Test
    void aConnectionClosedAfterTheServiceDrainedTwoMebibytesIsRetriedAndTheHintNamesTheKey() throws IOException {
        try (RawHttpServer raw = RawHttpServer.start(RawHttpServer::drainThenReset)) {
            URI to = UploadClient.endpoint(raw.baseUri());
            String host = "127.0.0.1:" + to.getPort();
            // The server sends 100 Continue at once, as a proxy in front of the service may, then reads 2 MiB, so at
            // least that much was handed over. 32 MiB is far more than the 2 MiB read and the socket buffers can hold,
            // so the client is still sending when the server resets the connection.
            MultipartBody body = body(new byte[32 * 1024 * 1024]);

            UploadFailure failure = notRecorded(send(to, KEY, body, fiveMinutes()), 3);

            assertThat(raw.connections()).isEqualTo(3);
            assertThat(waits).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2));
            assertThat(failure).isEqualTo(new UploadFailure(Reason.NETWORK, ErrorCode.UPLOAD,
                    "The connection to " + host + " failed before the whole upload was sent.",
                    "Check that this machine can reach " + host + ". The service closes the connection like this"
                            + " when it refuses the key or the hourly limit before reading a large upload; check"
                            + " WITNYX_API_KEY.", true, null, null, null));
        }
    }

    static Stream<Arguments> earlyRefusals() {
        return Stream.of(
                Arguments.of(401, "unauthorized", "the API key is unknown or revoked", "WWW-Authenticate: Bearer",
                        Reason.REJECTED),
                // A Retry-After above 60 ends the attempts, so there is one.
                Arguments.of(429, "rate_limited", "this API key has reached its uploads for the last hour",
                        "Retry-After: 1800", Reason.RATE_LIMITED));
    }

    @ParameterizedTest
    @MethodSource("earlyRefusals")
    void aLargeUploadThatTheServiceRefusesBeforeReadingItGetsTheAnswerAndSendsNoBody(int status, String code,
                                                                                     String message, String header,
                                                                                     Reason reason)
            throws IOException {
        String json = error(code, message, null);
        String answer = "HTTP/1.1 " + status + " Refused\r\n" + header + "\r\nContent-Type: application/json\r\n"
                + "Content-Length: " + json.length() + "\r\nConnection: close\r\n\r\n" + json;
        AtomicLong bodyRead = new AtomicLong();
        try (RawHttpServer raw = RawHttpServer.startOnRead(RawHttpServer.refuseEarly(answer, bodyRead))) {
            URI to = UploadClient.endpoint(raw.baseUri());
            String host = "127.0.0.1:" + to.getPort();
            // 32 MiB: without the expectation, the client is still sending when the service resets the connection
            // after 2 MiB, and whether it reads the answer before the reset is a race. On loopback it usually wins;
            // over a network the reset can drop the answer, and the refusal is a network failure. With it, no byte
            // of the body is sent, so there is no race.
            MultipartBody body = body(new byte[32 * 1024 * 1024]);

            UploadFailure failure = notRecorded(send(to, KEY, body, fiveMinutes()), 1);

            assertThat(raw.connections()).isEqualTo(1);
            assertThat(waits).isEmpty();
            assertThat(failure.reason()).isEqualTo(reason);
            assertThat(failure.code()).isEqualTo(ErrorCode.UPLOAD);
            assertThat(failure.message()).isEqualTo(host + " answered HTTP " + status + " (" + code + ": " + message
                    + ").");
            assertThat(failure.httpStatus()).isEqualTo(status);
            assertThat(failure.serviceCode()).isEqualTo(code);
            assertThat(raw.heads()).singleElement().satisfies(head ->
                    assertThat(head.toLowerCase(Locale.ROOT)).contains("\r\nexpect: 100-continue\r\n"));
            assertThat(bodyRead).hasValue(0);
        }
    }

    @Test
    void aServerThatIgnoresTheExpectationGetsTheBodyAfterTheJdksWait() throws IOException {
        try (RawHttpServer raw = RawHttpServer.startOnRead(RawHttpServer::createdAfterBody)) {
            URI to = UploadClient.endpoint(raw.baseUri());
            long started = System.nanoTime();

            Outcome outcome = send(to, KEY, body(SBOM), fiveMinutes());

            // The JDK waits 5 seconds for an answer to the expectation, then sends the body anyway.
            Duration took = Duration.ofNanos(System.nanoTime() - started);
            assertThat(outcome).isEqualTo(new Recorded(null, 1));
            assertThat(took).isBetween(Duration.ofSeconds(4), Duration.ofSeconds(60));
            assertThat(waits).isEmpty();
        }
    }

    @Test
    void httpsToAServerThatDoesNotSpeakTlsIsATlsFailureThatIsNotRetried() throws IOException {
        try (RawHttpServer raw = RawHttpServer.startBeforeReading(RawHttpServer::notTls)) {
            // An https URL to a server that does not speak TLS: the handshake fails before the request is sent.
            URI to = UploadClient.endpoint(URI.create("https://127.0.0.1:" + raw.baseUri().getPort()));
            String host = "127.0.0.1:" + to.getPort();
            MultipartBody body = body(new byte[3 * 1024 * 1024]);

            UploadFailure failure = notRecorded(send(to, KEY, body, fiveMinutes()), 1);

            assertThat(raw.connections()).isEqualTo(1);
            assertThat(waits).isEmpty();
            assertThat(failure.reason()).isEqualTo(Reason.TLS);
            assertThat(failure.code()).isEqualTo(ErrorCode.UPLOAD);
            // The JDK names the class: SSLException, or a subclass such as SSLHandshakeException.
            assertThat(failure.message()).matches("Could not make a secure connection to "
                    + Pattern.quote(host) + " \\(javax\\.net\\.ssl\\.SSL[A-Za-z]*Exception\\)\\.");
            assertThat(failure.hint()).isEqualTo("Check that " + host + " speaks https, with a valid certificate for"
                    + " its name from an authority that this machine trusts.");
            assertThat(failure.hint()).doesNotContain("WITNYX_API_KEY");
            assertThat(failure.retryable()).isFalse();
            assertThat(failure.httpStatus()).isNull();
        }
    }

    static Stream<Arguments> untrustedCertificates() {
        return Stream.of(
                Arguments.of(new SSLHandshakeException("PKIX path building failed"),
                        "javax.net.ssl.SSLHandshakeException"),
                Arguments.of(new IOException("handshake", new SSLHandshakeException("PKIX path building failed")),
                        "javax.net.ssl.SSLHandshakeException"),
                // The first SSLException in the chain of causes is the one named.
                Arguments.of(new SSLException("closed", new SSLHandshakeException("PKIX path building failed")),
                        "javax.net.ssl.SSLException"));
    }

    @ParameterizedTest
    @MethodSource("untrustedCertificates")
    void aServerWhoseCertificateIsNotTrustedIsATlsFailureThatNamesTheClassAndIsNotRetried(Throwable failure,
                                                                                           String named) {
        FailingHttpClient http = new FailingHttpClient(failure);
        URI to = URI.create("https://witnyx.example.com/api/v1/deploys");

        Outcome outcome;
        try (UploadClient client = new UploadClient(http, "witnyx/test", this::recordWait)) {
            outcome = client.send(to, KEY, body(SBOM), fiveMinutes());
        }

        assertThat(http.calls).isEqualTo(1);
        assertThat(waits).isEmpty();
        assertThat(notRecorded(outcome, 1)).isEqualTo(new UploadFailure(Reason.TLS, ErrorCode.UPLOAD,
                "Could not make a secure connection to witnyx.example.com (" + named + ").",
                "Check that witnyx.example.com speaks https, with a valid certificate for its name from an authority "
                        + "that this machine trusts.", false, null, null, null));
    }

    @ParameterizedTest
    @ValueSource(longs = {0, 1, 2 * 1024 * 1024 - 1})
    void theHintOfAnEarlyCloseDoesNotNameTheKeyBeforeTwoMebibytesWereHandedOver(long handedOver) {
        assertThat(UploadClient.closedEarly("h", handedOver).hint()).isEqualTo("Check that this machine can reach h.");
    }

    @ParameterizedTest
    @ValueSource(longs = {2 * 1024 * 1024, 2 * 1024 * 1024 + 1, 50L * 1024 * 1024})
    void theHintOfAnEarlyCloseNamesTheKeyFromTwoMebibytesHandedOver(long handedOver) {
        assertThat(UploadClient.closedEarly("h", handedOver).hint())
                .isEqualTo("Check that this machine can reach h. The service closes the connection like this when it"
                        + " refuses the key or the hourly limit before reading a large upload; check"
                        + " WITNYX_API_KEY.");
    }

    @Test
    void aConnectionLostAfterTheWholeBodyWasHandedOverIsNotRetried() throws IOException {
        try (RawHttpServer raw = RawHttpServer.start(RawHttpServer::closeAfterBody)) {
            URI to = UploadClient.endpoint(raw.baseUri());

            UploadFailure failure = notRecorded(send(to), 1);

            assertThat(raw.connections()).isEqualTo(1);
            assertThat(waits).isEmpty();
            assertThat(failure).isEqualTo(new UploadFailure(Reason.NETWORK, ErrorCode.UPLOAD,
                    "The connection to 127.0.0.1:" + to.getPort()
                            + " failed after the whole upload was sent, before an answer arrived.",
                    "The service may have recorded the upload before the connection failed.", true, null, null,
                    null));
        }
    }

    @Test
    void a429IsRetriedAfterTheSecondsOfItsRetryAfter() {
        answer(429, error("rate_limited", "over the hourly limit", null), Map.of("Retry-After", "2"));
        answer(201, RECEIPT);

        assertThat(send()).isEqualTo(new Recorded(READ, 2));
        assertThat(waits).containsExactly(Duration.ofSeconds(2));
    }

    @ParameterizedTest
    @CsvSource({"0, 0", "7, 7", "007, 7", "60, 60"})
    void aRetryAfterFromZeroToSixtySecondsIsWaitedFor(String retryAfter, long seconds) {
        answer(429, error("rate_limited", "over the hourly limit", null), Map.of("Retry-After", retryAfter));
        answer(201, RECEIPT);

        assertThat(send()).isEqualTo(new Recorded(READ, 2));
        assertThat(waits).containsExactly(Duration.ofSeconds(seconds));
    }

    static Stream<Map<String, String>> withoutAUsableRetryAfter() {
        return Stream.of(Map.of(), Map.of("Retry-After", "soon"), Map.of("Retry-After", "-1"),
                Map.of("Retry-After", "1.5"), Map.of("Retry-After", "Wed, 18 Nov 2026 10:00:00 GMT"));
    }

    @ParameterizedTest
    @MethodSource("withoutAUsableRetryAfter")
    void a429WithoutAUsableRetryAfterWaitsFiveSeconds(Map<String, String> headers) {
        answer(429, error("rate_limited", "over the hourly limit", null), headers);
        answer(201, RECEIPT);

        assertThat(send()).isEqualTo(new Recorded(READ, 2));
        assertThat(waits).containsExactly(Duration.ofSeconds(5));
    }

    @ParameterizedTest
    @ValueSource(strings = {"61", "3600", "99999999999999999999"})
    void aRetryAfterOverSixtySecondsEndsTheAttemptsAsRateLimited(String retryAfter) {
        answer(429, error("rate_limited", "over the hourly limit", null), Map.of("Retry-After", retryAfter));
        answer(201, RECEIPT);

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(waits).isEmpty();
        assertThat(failure).isEqualTo(new UploadFailure(Reason.RATE_LIMITED, ErrorCode.UPLOAD,
                host() + " answered HTTP 429 (rate_limited: over the hourly limit).", RATE_HINT, true, 429,
                "rate_limited", null));
    }

    @Test
    void threeRateLimitedAnswersEndAsRateLimited() {
        answer(429, error("rate_limited", "over the hourly limit", null), Map.of("Retry-After", "1"));

        UploadFailure failure = notRecorded(send(), 3);

        assertThat(server.requests()).hasSize(3);
        assertThat(waits).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(1));
        assertThat(failure.reason()).isEqualTo(Reason.RATE_LIMITED);
    }

    @Test
    void aWaitMustEndBeforeTheDeadlineToBeWaited() {
        answer(429, error("rate_limited", "over the hourly limit", null));
        answer(201, RECEIPT);

        // The 5-second wait would use up a 5-second deadline, leaving no time for the attempt after it.
        UploadFailure failure = notRecorded(
                send(endpoint, KEY, body(SBOM), Deadline.after(Duration.ofSeconds(5), clock)), 1);

        assertThat(waits).isEmpty();
        assertThat(failure.reason()).isEqualTo(Reason.RATE_LIMITED);
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void aWaitThatEndsBeforeTheDeadlineIsWaited() {
        answer(429, error("rate_limited", "over the hourly limit", null));
        answer(201, RECEIPT);

        Outcome outcome =
                send(endpoint, KEY, body(SBOM), Deadline.after(Duration.ofSeconds(6), clock));

        assertThat(outcome).isEqualTo(new Recorded(READ, 2));
        assertThat(waits).containsExactly(Duration.ofSeconds(5));
    }

    @Test
    void whenTheNextWaitDoesNotFitTheLastFailureIsTheResult() throws IOException {
        URI to = UploadClient.endpoint(URI.create("http://127.0.0.1:" + closedPort()));

        // Attempt 1, a 1-second wait, attempt 2; the 2-second wait does not fit in the second that is left.
        UploadFailure failure = notRecorded(
                send(to, KEY, body(SBOM), Deadline.after(Duration.ofSeconds(2), clock)), 2);

        assertThat(waits).containsExactly(Duration.ofSeconds(1));
        assertThat(failure.reason()).isEqualTo(Reason.NETWORK);
        assertThat(failure.message()).startsWith("Could not connect to ");
    }

    @Test
    void noTimeLeftBeforeTheFirstAttemptIsATimeoutAndNothingIsSent() {
        answer(201, RECEIPT);
        Deadline deadline = Deadline.after(Duration.ofSeconds(1), clock);
        clock.advance(Duration.ofSeconds(1));

        UploadFailure failure = notRecorded(send(endpoint, KEY, body(SBOM), deadline), 0);

        assertThat(server.requests()).isEmpty();
        assertThat(failure).isEqualTo(new UploadFailure(Reason.TIMEOUT, ErrorCode.UPLOAD,
                "Timed out before anything was sent to " + host() + ": time budget of 1 s exceeded.",
                "Raise --timeout, or check that this machine can reach " + host() + ".", true, null, null, null));
    }

    @Test
    void aTimeoutAfterTheWholeBodyWasSentIsNotRetried() {
        server.onDelayed("POST", UploadClient.PATH, Duration.ofSeconds(3), 201, RECEIPT);
        // A real clock: the attempt runs out of time while the server holds back its answer.
        Deadline deadline = Deadline.after(Duration.ofMillis(300), Clock.systemUTC());

        UploadFailure failure = notRecorded(send(endpoint, KEY, body(SBOM), deadline), 1);

        assertThat(server.requests()).hasSize(1);
        assertThat(waits).isEmpty();
        assertThat(failure.reason()).isEqualTo(Reason.TIMEOUT);
        assertThat(failure.message()).startsWith("Timed out waiting for " + host() + ": time budget of ");
        assertThat(failure.hint()).isEqualTo("Raise --timeout, or check that this machine can reach " + host() + ".");
        assertThat(failure.retryable()).isTrue();
        assertThat(failure.httpStatus()).isNull();
    }

    @Test
    void theContractsOwn500IsRetriedAfterOneAndTwoSeconds() {
        String internal = error("internal", "the service failed", null);
        answer(500, internal);
        answer(500, internal);
        answer(201, RECEIPT);

        assertThat(send()).isEqualTo(new Recorded(READ, 3));
        assertThat(waits).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2));
    }

    @Test
    void theContractsOwn500ThreeTimesEndsAsAnHttpStatus() {
        answer(500, error("internal", "the service failed", null));

        UploadFailure failure = notRecorded(send(), 3);

        assertThat(failure).isEqualTo(new UploadFailure(Reason.HTTP_STATUS, ErrorCode.UPLOAD,
                host() + " answered HTTP 500 (internal: the service failed).",
                "The service failed and recorded nothing; upload again later.", true, 500, "internal", null));
    }

    static Stream<Arguments> otherServerErrors() {
        return Stream.of(
                Arguments.of(500, error("database", "the database failed", null)),
                Arguments.of(500, "<html><body>Internal Server Error</body></html>"),
                Arguments.of(500, ""),
                Arguments.of(502, ""),
                Arguments.of(503, error("internal", "the service failed", null)),
                Arguments.of(504, error("internal", "the service failed", null)));
    }

    @ParameterizedTest
    @MethodSource("otherServerErrors")
    void anyOtherServerErrorIsNotRetriedBecauseTheUploadMayHaveBeenRecorded(int status, String body) {
        answer(status, body);
        answer(201, RECEIPT);

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(server.requests()).hasSize(1);
        assertThat(waits).isEmpty();
        assertThat(failure.reason()).isEqualTo(Reason.HTTP_STATUS);
        assertThat(failure.httpStatus()).isEqualTo(status);
        assertThat(failure.hint()).isEqualTo(MAYBE_RECORDED_HINT);
        assertThat(failure.retryable()).isTrue();
    }

    @Test
    void aRedirectIsNeverFollowed() {
        answer(302, "", Map.of("Location", server.baseUri() + "/elsewhere"));
        server.on("POST", "/elsewhere", 201, RECEIPT);

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(server.requests()).extracting(StubHttpServer.Recorded::path).containsExactly("/api/v1/deploys");
        assertThat(failure).isEqualTo(new UploadFailure(Reason.HTTP_STATUS, ErrorCode.UPLOAD,
                host() + " answered HTTP 302.",
                "Redirects are never followed, because they would carry the key; check the service's address.",
                false, 302, null, null));
    }

    @Test
    void anyOtherSuccessIsNotARecord() {
        answer(200, RECEIPT);

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure).isEqualTo(new UploadFailure(Reason.HTTP_STATUS, ErrorCode.UPLOAD,
                host() + " answered HTTP 200.",
                "Check the service's address: the upload service answers 201 when it records an upload.", false,
                200, null, null));
    }

    // Refusals and the service's own words (ruling 8)

    @Test
    void aRefusedMetadataIsRejectedWithTheServicesCodeAndField() {
        answer(400, error("metadata_invalid", "gaps[3].reason is not a reason", "gaps[3].reason"));

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure).isEqualTo(new UploadFailure(Reason.REJECTED, ErrorCode.UPLOAD,
                host() + " answered HTTP 400 (metadata_invalid: gaps[3].reason is not a reason).", UPGRADE_HINT,
                false, 400, "metadata_invalid", "gaps[3].reason"));
        assertThat(waits).isEmpty();
    }

    @Test
    void aRefusedKeyIsRejectedAndTheHintShowsOnlyItsPrefix() {
        answer(401, error("unauthorized", "the key is not valid", null), Map.of("WWW-Authenticate", "Bearer"));

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure).isEqualTo(new UploadFailure(Reason.REJECTED, ErrorCode.UPLOAD,
                host() + " answered HTTP 401 (unauthorized: the key is not valid).",
                "The service refused the key that starts with " + PREFIX
                        + ": check WITNYX_API_KEY, and whether the key was revoked.", false, 401, "unauthorized",
                null));
    }

    @Test
    void aRefusedKeyOfAnotherFormatIsNotShownAtAll() {
        String key = "my-own-token-0123456789";
        answer(401, error("unauthorized", "the key is not valid", null));

        Outcome outcome = send(endpoint, key, body(SBOM), fiveMinutes());

        UploadFailure failure = notRecorded(outcome, 1);
        assertThat(failure.toString()).doesNotContain("my-own-tok");
        assertThat(failure.hint())
                .isEqualTo("The service refused the key: check WITNYX_API_KEY, and whether the key was revoked.");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "403|Forbidden|The service refused what this version of witnyx sent; upgrade witnyx if a newer"
                    + " version exists.",
            "404|Not Found|Check the service's address: HOST has no upload endpoint at /api/v1/deploys.",
            "405|Method Not Allowed|Check the service's address: HOST has no upload endpoint at /api/v1/deploys.",
            "413|Content Too Large|The upload is over one of the service's limits: at most 50 MiB for the SBOM, 8 MiB"
                    + " for the report and 64 KiB for the metadata, and a cap on the values each may hold. The"
                    + " service's message says which.",
            "415|Unsupported Media Type|The service refused what this version of witnyx sent; upgrade"
                    + " witnyx if a newer version exists."})
    void otherClientErrorsAreRejectedAndASpringBootErrorPageGivesNoServiceCode(int status, String error,
                                                                               String hint) {
        answer(status, "{\"timestamp\":\"2026-11-18T10:00:00.000+00:00\",\"status\":" + status + ",\"error\":\""
                + error + "\",\"path\":\"/api/v1/deploys\"}");

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure).isEqualTo(new UploadFailure(Reason.REJECTED, ErrorCode.UPLOAD,
                host() + " answered HTTP " + status + ".", hint.replace("HOST", host()), false, status, null, null));
        assertThat(waits).isEmpty();
    }

    @Test
    void anHtmlErrorPageGivesNoServiceCode() {
        answer(403, "<html><head><title>403 Forbidden</title></head><body>Forbidden</body></html>");

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure.reason()).isEqualTo(Reason.REJECTED);
        assertThat(failure.message()).isEqualTo(host() + " answered HTTP 403.");
        assertThat(failure.serviceCode()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"m\"}}",
            "{\"error\":{\"code\":\"rate-limited\",\"message\":\"m\"}}",
            "{\"error\":{\"code\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"message\":\"m\"}}",
            "{\"error\":{\"code\":\"\",\"message\":\"m\"}}",
            "{\"error\":{\"code\":42,\"message\":\"m\"}}",
            "{\"error\":{\"code\":[\"unauthorized\"],\"message\":\"m\"}}"})
    void aServiceCodeOutsideTheContractsPatternIsLeftOut(String answer) {
        answer(400, answer);

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure.serviceCode()).isNull();
        assertThat(failure.message()).isEqualTo(host() + " answered HTTP 400 (m).");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
            "\"gaps[3] reason\"",
            "7"})
    void aServiceFieldOutsideTheContractsPatternIsLeftOut(String field) {
        answer(400, "{\"error\":{\"code\":\"metadata_invalid\",\"field\":" + field + "}}");

        UploadFailure failure = notRecorded(send(), 1);

        assertThat(failure.serviceCode()).isEqualTo("metadata_invalid");
        assertThat(failure.serviceField()).isNull();
        assertThat(failure.message()).isEqualTo(host() + " answered HTTP 400 (metadata_invalid).");
    }

    @Test
    void aServiceFieldOf64CharactersIsKept() {
        String field = "gaps[3]." + "a".repeat(56);
        answer(400, error("metadata_invalid", "not valid", field));

        assertThat(notRecorded(send(), 1).serviceField()).isEqualTo(field).hasSize(64);
    }

    @Test
    void theServicesMessageIsCutTo300CodePointsWithoutSplittingAPair() {
        String face = new String(Character.toChars(0x1F600));
        answer(400, error("bad_request", "a" + face.repeat(400), null));

        UploadFailure failure = notRecorded(send(), 1);

        // "a" and 299 faces are 300 code points; a cut by chars would end on half a face.
        assertThat(failure.message())
                .isEqualTo(host() + " answered HTTP 400 (bad_request: a" + face.repeat(299) + ").");
    }

    @Test
    void aMessageOf300CodePointsIsKeptWhole() {
        String message = new String(Character.toChars(0x1F600)).repeat(300);
        answer(400, error("bad_request", message, null));

        assertThat(notRecorded(send(), 1).message())
                .isEqualTo(host() + " answered HTTP 400 (bad_request: " + message + ").");
    }

    @Test
    void controlAndFormatCharactersInTheServicesMessageBecomeQuestionMarks() {
        // ESC starts a terminal sequence, 0x9B is its C1 form, U+202E reverses the text after it, U+200B is invisible.
        String message = "a" + (char) 0x1B + "[31m" + (char) 0x9B + "b" + (char) 0x202E + "c" + (char) 0x200B + "d"
                + new String(Character.toChars(0xE0041)) + (char) 0x7F + "e";
        answer(400, error("bad_request", message, null));

        assertThat(notRecorded(send(), 1).message())
                .isEqualTo(host() + " answered HTTP 400 (bad_request: a?[31m?b?c?d??e).");
    }

    @Test
    void theMessageIsCleanedBeforeItIsCut() {
        answer(400, error("bad_request", "a" + String.valueOf((char) 0x202E).repeat(400), null));

        assertThat(notRecorded(send(), 1).message())
                .isEqualTo(host() + " answered HTTP 400 (bad_request: a" + "?".repeat(299) + ").");
    }

    // Interruption

    @Test
    void anInterruptDuringAWaitEndsTheAttemptsAndKeepsTheFlag() throws IOException {
        URI to = UploadClient.endpoint(URI.create("http://127.0.0.1:" + closedPort()));
        Outcome outcome;
        try (UploadClient client = UploadClient.create("1.2.3", wait -> {
            throw new InterruptedException();
        }, to)) {
            outcome = client.send(to, KEY, body(SBOM), fiveMinutes());
        }
        // Read and cleared, so the next test starts clean. Closing the client kept it.
        boolean interrupted = Thread.interrupted();

        assertThat(interrupted).isTrue();
        assertThat(notRecorded(outcome, 1)).isEqualTo(new UploadFailure(Reason.NETWORK, ErrorCode.UPLOAD,
                "The upload to 127.0.0.1:" + to.getPort() + " was interrupted.", null, true, null, null, null));
    }

    @Test
    void anInterruptWhileWaitingForTheAnswerEndsTheAttemptsAndKeepsTheFlag() throws Exception {
        server.onDelayed("POST", UploadClient.PATH, Duration.ofSeconds(5), 201, RECEIPT);
        CompletableFuture<Outcome> outcome = new CompletableFuture<>();
        AtomicBoolean interrupted = new AtomicBoolean();
        Thread sender = Thread.ofPlatform().start(() -> {
            try {
                outcome.complete(send());
            } catch (RuntimeException e) {
                outcome.completeExceptionally(e);
            }
            interrupted.set(Thread.currentThread().isInterrupted());
        });
        // The stub records a request once it has read the whole body, before it holds back its answer.
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (server.requests().isEmpty() && System.nanoTime() < end) {
            Thread.sleep(10);
        }

        sender.interrupt();
        sender.join(5_000);

        assertThat(interrupted).isTrue();
        assertThat(notRecorded(outcome.get(5, TimeUnit.SECONDS), 1).message())
                .isEqualTo("The upload to " + host() + " was interrupted.");
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "LocalHost", "127.0.0.1", "127.9.9.9", "::1", "[::1]"})
    void isLoopbackAcceptsLocalhostAndLoopbackLiterals(String host) {
        assertThat(UploadClient.isLoopback(host)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"example.com", "10.0.0.1", "192.168.1.1", "0.0.0.0", "2001:db8::1", "localhost.example.com", ""})
    void isLoopbackRefusesOtherHosts(String host) {
        assertThat(UploadClient.isLoopback(host)).isFalse();
    }

    @Test
    void isLoopbackRefusesNull() {
        assertThat(UploadClient.isLoopback(null)).isFalse();
    }
}
