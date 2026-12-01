package com.witnyx.core.feeds;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * GET and POST with retries: 429 and 5xx are retried with exponential backoff, honouring Retry-After. Each call
 * names the media type it accepts and the most body bytes it reads. The cap applies while the body arrives, so a
 * larger body is never held in memory (Plan 4A ruling 7).
 */
public final class HttpTransport {

    /** The Accept header of the feeds and OSV. */
    public static final String JSON = "application/json";
    /** The Accept header of security.txt. */
    public static final String TEXT = "text/plain";

    @FunctionalInterface
    public interface Sleeper {
        void sleep(Duration duration) throws InterruptedException;
    }

    private static final Duration MAX_RETRY_WAIT = Duration.ofSeconds(30);

    private final HttpClient client;
    private final String userAgent;
    private final Sleeper sleeper;
    private final int maxRetries;
    private final Duration requestTimeout;

    public HttpTransport(HttpClient client, String userAgent, Sleeper sleeper, int maxRetries, Duration requestTimeout) {
        this.client = client;
        this.userAgent = userAgent;
        this.sleeper = sleeper;
        this.maxRetries = maxRetries;
        this.requestTimeout = requestTimeout;
    }

    /** Production settings: 10 s connect, 30 s per request, 3 retries, redirects followed (except https to http). */
    public static HttpTransport create(String version) {
        return create(version, HttpClient.Redirect.NORMAL);
    }

    /** Production settings with another redirect policy; security.txt is fetched with {@code NEVER}. */
    public static HttpTransport create(String version, HttpClient.Redirect redirect) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(redirect)
                .build();
        return new HttpTransport(client, "witnyx/" + version + " (+https://witnyx.dev)",
                Thread::sleep, 3, Duration.ofSeconds(30));
    }

    /** Whether the client follows redirects; {@link SecurityTxtClient} needs one that does not. */
    boolean followsRedirects() {
        return client.followRedirects() != HttpClient.Redirect.NEVER;
    }

    /**
     * The body of a GET, decoded as UTF-8.
     *
     * @param accept   the Accept header, {@link #JSON} or {@link #TEXT}
     * @param maxBytes the most body bytes read; a larger 2xx body is a {@link FeedException}
     */
    public String get(URI uri, Deadline deadline, String accept, int maxBytes) throws FeedException {
        return send(HttpRequest.newBuilder(uri).GET(), deadline, accept, maxBytes);
    }

    /** The body of a POST of {@code json}, decoded as UTF-8; it accepts {@link #JSON}. */
    public String postJson(URI uri, String json, Deadline deadline, int maxBytes) throws FeedException {
        return send(HttpRequest.newBuilder(uri)
                .header("Content-Type", JSON)
                .POST(HttpRequest.BodyPublishers.ofString(json)), deadline, JSON, maxBytes);
    }

    private String send(HttpRequest.Builder builder, Deadline deadline, String accept, int maxBytes)
            throws FeedException {
        if (maxBytes < 1) {
            throw new IllegalArgumentException("maxBytes must be at least 1, was " + maxBytes);
        }
        builder.header("User-Agent", userAgent).header("Accept", accept);
        URI uri = builder.copy().timeout(requestTimeout).build().uri();
        FeedException last = null;
        for (int attempt = 0; attempt <= maxRetries; attempt++) {
            if (attempt > 0) {
                Duration wait = backoff(attempt, last);
                if (deadline.remaining(wait).compareTo(wait) < 0) {
                    throw new FeedException(uri, outOfTime(deadline, last), false, null);
                }
                pause(wait, uri);
            }
            Duration timeout = deadline.remaining(requestTimeout);
            if (timeout.isZero()) {
                throw new FeedException(uri, deadline.exceededMessage(), false, null);
            }
            HttpRequest request = builder.timeout(timeout).build();
            CompletableFuture<HttpResponse<String>> future = client.sendAsync(request,
                    info -> new CappedBody(maxBytes, info.statusCode() >= 200 && info.statusCode() < 300));
            try {
                HttpResponse<String> response = future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
                int status = response.statusCode();
                if (status >= 200 && status < 300) {
                    return response.body();
                }
                if (status >= 300 && status < 400) {
                    // Returned only when the client's policy does not follow it (NEVER, or https to http).
                    throw new FeedException(uri, "redirect not followed (HTTP " + status + ")", false, null);
                }
                boolean retryable = status == 429 || status >= 500;
                last = new FeedException(uri, "HTTP " + status + " from " + uri.getHost(), retryable, retryAfter(response));
                if (!retryable) {
                    throw last;
                }
            } catch (TimeoutException e) {
                future.cancel(true);
                last = timedOut(uri, deadline);
            } catch (ExecutionException e) {
                Throwable cause = e.getCause() != null ? e.getCause() : e;
                if (cause instanceof TooLarge) {
                    throw new FeedException(uri, "response from " + uri.getHost() + " is larger than " + size(maxBytes),
                            false, null);
                }
                if (cause instanceof HttpTimeoutException) {
                    last = timedOut(uri, deadline);
                } else if (cause instanceof IOException io) {
                    String reason = io.getMessage() != null ? io.getMessage() : io.getClass().getSimpleName();
                    last = new FeedException(uri, "Could not reach " + uri.getHost() + ": " + reason, true, null);
                } else {
                    String reason = cause.getMessage() != null ? cause.getMessage() : cause.getClass().getSimpleName();
                    throw new FeedException(uri, "Request to " + uri.getHost() + " failed: " + reason, false, null);
                }
            } catch (InterruptedException e) {
                future.cancel(true);
                Thread.currentThread().interrupt();
                throw new FeedException(uri, "Interrupted", false, null);
            }
        }
        throw last;
    }

    /** A timed-out attempt: the budget failure when the whole run is out of time, else a retryable timeout. */
    private static FeedException timedOut(URI uri, Deadline deadline) throws FeedException {
        if (deadline.expired()) {
            throw new FeedException(uri, deadline.exceededMessage(), false, null);
        }
        return new FeedException(uri, "Timed out waiting for " + uri.getHost(), true, null);
    }

    private static String outOfTime(Deadline deadline, FeedException last) {
        return last == null ? deadline.exceededMessage()
                : deadline.exceededMessage() + " (last error: " + last.getMessage() + ")";
    }

    private static Duration backoff(int attempt, FeedException last) {
        if (last != null && last.retryAfter() != null) {
            return last.retryAfter().compareTo(MAX_RETRY_WAIT) > 0 ? MAX_RETRY_WAIT : last.retryAfter();
        }
        return Duration.ofSeconds(1L << (attempt - 1));
    }

    private void pause(Duration duration, URI uri) throws FeedException {
        try {
            sleeper.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new FeedException(uri, "Interrupted", false, null);
        }
    }

    /**
     * Retry-After in seconds; null when absent, an HTTP date, or longer than nine digits (twenty digits would overflow
     * a long; nine are already about 31 years, and every wait is capped at {@link #MAX_RETRY_WAIT}).
     */
    private static Duration retryAfter(HttpResponse<?> response) {
        return response.headers().firstValue("Retry-After")
                .filter(v -> v.matches("[0-9]{1,9}"))
                .map(v -> Duration.ofSeconds(Long.parseLong(v)))
                .orElse(null);
    }

    /** "16 MiB", "32 KiB" or "100 bytes": how an error message names a cap. */
    static String size(int bytes) {
        if (bytes % (1024 * 1024) == 0) {
            return bytes / (1024 * 1024) + " MiB";
        }
        if (bytes % 1024 == 0) {
            return bytes / 1024 + " KiB";
        }
        return bytes + " bytes";
    }

    /**
     * Reads a body as UTF-8 and counts its bytes as they arrive. A 2xx body over the cap stops the read and fails with
     * {@link TooLarge}. Any other body is never used: it is counted and dropped, and the read stops at the cap, so the
     * status decides what happens, as before.
     */
    static final class CappedBody implements HttpResponse.BodySubscriber<String> {

        private final int maxBytes;
        private final boolean keep;
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<String> body = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private long received;

        CappedBody(int maxBytes, boolean keep) {
            this.maxBytes = maxBytes;
            this.keep = keep;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            if (body.isDone()) {
                return;
            }
            for (ByteBuffer buffer : buffers) {
                received += buffer.remaining();
                if (received > maxBytes) {
                    // Complete first, then cancel: over HTTP/2 cancel() fails the subscriber at once with an
                    // IOException, which must not win over this outcome (the order of the JDK's LimitingSubscriber).
                    if (keep) {
                        body.completeExceptionally(new TooLarge());
                    } else {
                        body.complete("");
                    }
                    subscription.cancel();
                    return;
                }
                if (keep) {
                    byte[] chunk = new byte[buffer.remaining()];
                    buffer.get(chunk);
                    bytes.writeBytes(chunk);
                }
            }
        }

        @Override
        public void onError(Throwable throwable) {
            body.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            body.complete(keep ? bytes.toString(StandardCharsets.UTF_8) : "");
        }

        @Override
        public CompletionStage<String> getBody() {
            return body;
        }
    }

    /** A 2xx body larger than the call's cap. */
    static final class TooLarge extends IOException {
    }
}
