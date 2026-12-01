package com.witnyx.core.feeds;

import java.time.Instant;
import com.witnyx.core.testing.MutableClock;
import com.witnyx.core.testing.StubHttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HttpTransportTest {

    /** A cap no test body reaches, except where a test says so. */
    private static final int CAP = 1024;

    private StubHttpServer server;
    private final List<Duration> sleeps = new ArrayList<>();

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private HttpTransport transport(int maxRetries) {
        return new HttpTransport(HttpClient.newHttpClient(), "witnyx/test (+https://witnyx.dev)",
                sleeps::add, maxRetries, Duration.ofSeconds(5));
    }

    private URI url(String path) {
        return server.baseUri().resolve(path);
    }

    /** A GET that accepts JSON, with the deadline and cap most tests need. */
    private static String get(HttpTransport http, URI uri, Deadline deadline) throws FeedException {
        return http.get(uri, deadline, HttpTransport.JSON, CAP);
    }

    private static String get(HttpTransport http, URI uri) throws FeedException {
        return get(http, uri, Deadline.NONE);
    }

    @Test
    void returnsTheBodyAndSendsTheUserAgent() throws Exception {
        server.on("GET", "/x", 200, "{\"ok\":true}");

        assertThat(get(transport(3), url("/x"))).isEqualTo("{\"ok\":true}");
        assertThat(server.requests().getFirst().headers().get("User-agent"))
                .containsExactly("witnyx/test (+https://witnyx.dev)");
    }

    @Test
    void postsJson() throws Exception {
        server.on("POST", "/q", 200, "{}");

        transport(0).postJson(url("/q"), "{\"a\":1}", Deadline.NONE, CAP);

        assertThat(server.requests().getFirst().body()).isEqualTo("{\"a\":1}");
        assertThat(server.requests().getFirst().headers().get("Accept")).containsExactly("application/json");
        assertThat(server.requests().getFirst().headers().get("Content-type")).containsExactly("application/json");
    }

    @Test
    void sendsTheAcceptHeaderEachCallNames() throws Exception {
        server.on("GET", "/feed", 200, "{}").on("GET", "/text", 200, "Contact: x");

        transport(0).get(url("/feed"), Deadline.NONE, HttpTransport.JSON, CAP);
        transport(0).get(url("/text"), Deadline.NONE, HttpTransport.TEXT, CAP);

        assertThat(server.requests()).extracting(r -> r.headers().get("Accept"))
                .containsExactly(List.of("application/json"), List.of("text/plain"));
    }

    @Test
    void readsABodyExactlyAsLargeAsTheCap() throws Exception {
        server.on("GET", "/x", 200, "x".repeat(CAP));

        assertThat(get(transport(0), url("/x"))).hasSize(CAP);
    }

    @Test
    void refusesABodyOneByteOverTheCap() {
        server.on("GET", "/x", 200, "x".repeat(CAP + 1));

        assertThatThrownBy(() -> get(transport(3), url("/x")))
                .isInstanceOfSatisfying(FeedException.class, e -> {
                    assertThat(e.getMessage()).isEqualTo("response from 127.0.0.1 is larger than 1 KiB");
                    assertThat(e.retryable()).isFalse();
                });
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void countsBytesNotCharacters() throws Exception {
        String twoBytes = String.valueOf((char) 0xE9);
        server.on("GET", "/fits", 200, twoBytes.repeat(CAP / 2))
                .on("GET", "/over", 200, twoBytes.repeat(CAP / 2) + "x");

        assertThat(get(transport(0), url("/fits"))).isEqualTo(twoBytes.repeat(CAP / 2));
        assertThatThrownBy(() -> get(transport(0), url("/over"))).hasMessageContaining("is larger than 1 KiB");
    }

    @Test
    void anErrorStatusStillDecidesWhenItsBodyIsOverTheCap() throws Exception {
        server.on("GET", "/gone", 404, "x".repeat(CAP * 4));
        server.on("GET", "/busy", 503, "x".repeat(CAP * 4)).on("GET", "/busy", 200, "done");

        // The body of an error is never used, so its size changes nothing: 404 is not retried, 503 is.
        assertThatThrownBy(() -> get(transport(3), url("/gone"))).hasMessage("HTTP 404 from 127.0.0.1");
        assertThat(get(transport(3), url("/busy"))).isEqualTo("done");
        assertThat(sleeps).containsExactly(Duration.ofSeconds(1));
    }

    @Test
    void namesCapsInTheUnitTheyAreWrittenIn() {
        assertThat(HttpTransport.size(16 * 1024 * 1024)).isEqualTo("16 MiB");
        assertThat(HttpTransport.size(32 * 1024)).isEqualTo("32 KiB");
        assertThat(HttpTransport.size(1000)).isEqualTo("1000 bytes");
    }

    @Test
    void refusesACapBelowOneByte() {
        assertThatThrownBy(() -> transport(0).get(url("/x"), Deadline.NONE, HttpTransport.JSON, 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxBytes must be at least 1, was 0");
    }

    @Test
    void retriesServerErrorsWithBackoff() throws Exception {
        server.on("GET", "/x", 503, "").on("GET", "/x", 200, "done");

        assertThat(get(transport(3), url("/x"))).isEqualTo("done");
        assertThat(sleeps).containsExactly(Duration.ofSeconds(1));
    }

    @Test
    void honoursRetryAfter() throws Exception {
        server.on("GET", "/x", 429, "", Map.of("Retry-After", "2")).on("GET", "/x", 200, "done");

        get(transport(3), url("/x"));

        assertThat(sleeps).containsExactly(Duration.ofSeconds(2));
    }

    @Test
    void ignoresARetryAfterTooLongToBeANumberOfSeconds() {
        server.on("GET", "/x", 404, "", Map.of("Retry-After", "99999999999999999999"));

        // Twenty digits overflow a long; the header is ignored instead of failing the run.
        assertThatThrownBy(() -> get(transport(3), url("/x")))
                .isInstanceOfSatisfying(FeedException.class, e -> {
                    assertThat(e.getMessage()).contains("HTTP 404");
                    assertThat(e.retryable()).isFalse();
                    assertThat(e.retryAfter()).isNull();
                });
    }

    @Test
    void retriesWithTheUsualBackoffWhenRetryAfterIsTooLong() throws Exception {
        server.on("GET", "/x", 503, "", Map.of("Retry-After", "99999999999999999999")).on("GET", "/x", 200, "done");

        assertThat(get(transport(3), url("/x"))).isEqualTo("done");
        assertThat(sleeps).containsExactly(Duration.ofSeconds(1));
    }

    @Test
    void capsALongButReadableRetryAfter() throws Exception {
        server.on("GET", "/x", 429, "", Map.of("Retry-After", "999999999")).on("GET", "/x", 200, "done");

        assertThat(get(transport(3), url("/x"))).isEqualTo("done");
        assertThat(sleeps).containsExactly(Duration.ofSeconds(30));
    }

    @Test
    void doesNotRetryClientErrors() {
        server.on("GET", "/x", 404, "");

        assertThatThrownBy(() -> get(transport(3), url("/x")))
                .isInstanceOfSatisfying(FeedException.class, e -> assertThat(e.retryable()).isFalse());
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void givesUpAfterTheLastRetry() {
        server.on("GET", "/x", 500, "");

        assertThatThrownBy(() -> get(transport(3), url("/x")))
                .isInstanceOfSatisfying(FeedException.class, e -> assertThat(e.retryable()).isTrue());
        assertThat(server.requests()).hasSize(4);
        assertThat(sleeps).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2), Duration.ofSeconds(4));
    }

    @Test
    void reportsUnreachableHosts() throws IOException {
        StubHttpServer closed = StubHttpServer.start();
        URI gone = closed.baseUri().resolve("/x");
        closed.close();

        assertThatThrownBy(() -> get(transport(0), gone))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("Could not reach")
                .hasMessageNotContaining("null");
    }

    @Test
    void stopsRetryingWhenTheNextWaitWouldOverrunTheBudget() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-14T09:12:03Z"));
        try (StubHttpServer stub = StubHttpServer.start()) {
            stub.on("GET", "/busy", 503, "");
            HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", clock::advance, 3,
                    Duration.ofSeconds(30));
            Deadline deadline = Deadline.after(Duration.ofSeconds(2), clock);

            assertThatThrownBy(() -> get(http, stub.baseUri().resolve("/busy"), deadline))
                    .isInstanceOf(FeedException.class)
                    .hasMessageStartingWith("time budget of 2 s exceeded")
                    .hasMessageContaining("HTTP 503");
            // Attempt 1, a 1 s wait, attempt 2; the next 2 s wait would overrun.
            assertThat(stub.requests()).hasSize(2);
        }
    }

    @Test
    void sendsNothingOnceTheBudgetIsSpent() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-14T09:12:03Z"));
        try (StubHttpServer stub = StubHttpServer.start()) {
            stub.on("GET", "/ok", 200, "{}");
            HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 3,
                    Duration.ofSeconds(30));
            Deadline deadline = Deadline.after(Duration.ofSeconds(1), clock);
            clock.advance(Duration.ofSeconds(1));

            assertThatThrownBy(() -> get(http, stub.baseUri().resolve("/ok"), deadline))
                    .hasMessage("time budget of 1 s exceeded");
            assertThat(stub.requests()).isEmpty();
        }
    }

    @Test
    void aStalledBodyIsCutOffByTheRequestTimeout() throws Exception {
        HttpServer slow = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        slow.createContext("/stall", exchange -> {
            try (exchange) {
                exchange.sendResponseHeaders(200, 10);
                exchange.getResponseBody().flush();
                Thread.sleep(3000);
                exchange.getResponseBody().write("0123456789".getBytes());
            } catch (IOException | InterruptedException ignored) {
                // the client gave up
            }
        });
        slow.start();
        try {
            HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                    Duration.ofMillis(500));
            URI uri = URI.create("http://127.0.0.1:" + slow.getAddress().getPort() + "/stall");
            long start = System.nanoTime();

            assertThatThrownBy(() -> get(http, uri))
                    .isInstanceOf(FeedException.class)
                    .hasMessageContaining("Timed out");
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(2500));
        } finally {
            slow.stop(0);
        }
    }
}
