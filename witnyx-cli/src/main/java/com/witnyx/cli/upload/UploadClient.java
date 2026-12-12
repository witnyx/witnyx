package com.witnyx.cli.upload;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.witnyx.cli.upload.UploadFailure.Reason;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.feeds.Deadline;

import javax.net.ssl.SSLException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Sends one upload to the service's {@code /api/v1/deploys} and reads the answer (upload contract, version 1; Plan U
 * rulings 4, 7, 8 and 18). The key goes only into the {@code Authorization} header of a request to the endpoint the
 * caller names. It is never in a message, a hint or an exception, except for the prefix of an {@code wxk_} key, which
 * the service itself shows, in the hint of a refused key.
 *
 * <p>Each attempt is {@code sendAsync}, then {@code get} with the time left before the deadline, then
 * {@code cancel(true)} when that runs out, as core's {@code HttpTransport} does. There is no cap per request, so a
 * 50 MiB SBOM on a slow line can finish within {@code --timeout}. At most {@link #MAX_ATTEMPTS} attempts are made,
 * and only when the service cannot have recorded the upload: no connection, a connection that failed before the whole
 * body was handed over, a 429, or the contract's own 500 {@code internal}. A secure connection that did not come up is
 * not retried: an untrusted certificate or a server that does not speak TLS fails the same way again. Every wait must
 * fit before the deadline.
 *
 * <p>It owns its {@link HttpClient}: {@link #close()} closes it, so its selector thread and any connection left after
 * a cancelled attempt end with the run, not with the JVM. The command uses it in try-with-resources.
 */
public final class UploadClient implements AutoCloseable {

    public static final String PATH = "/api/v1/deploys";
    /** The most bytes of an answer that are read, whatever its status; a larger answer is not read at all. */
    public static final int ANSWER_CAP = 64 * 1024;
    public static final int MAX_ATTEMPTS = 3;

    /** What came of {@link #send}: the service recorded the upload, or it did not. */
    public sealed interface Outcome permits Recorded, NotRecorded {
    }

    /** The service answered 201. {@code receipt} is null when the answer could not be read; it is still recorded. */
    public record Recorded(Receipt receipt, int attempts) implements Outcome {
    }

    /** The service did not record the upload. {@code attempts} is 0 when nothing was sent. */
    public record NotRecorded(UploadFailure failure, int attempts) implements Outcome {
    }

    /** The members of a 201 answer that the CLI uses, each checked against the contract (ruling 8). */
    public record Receipt(String deploy, String service, String receivedAt, long evidenceSeq, String evidenceHash,
                          String sbomSha256, int gapsRecorded) {
    }

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    /** The time of an attempt under {@link Deadline#NONE}, which never runs out; the command always has a deadline. */
    private static final Duration UNLIMITED = Duration.ofMillis(Long.MAX_VALUE);
    /** The wait after a 429 without a usable {@code Retry-After}. */
    private static final Duration RATE_LIMIT_WAIT = Duration.ofSeconds(5);
    /** The longest {@code Retry-After} that is waited for; a longer one ends the attempts. */
    private static final long MAX_RETRY_AFTER = 60;
    /**
     * After an early 401, 429 or 415, the service's container reads at most 2 MiB of the rest of the body, then closes
     * the connection (the contract's second note). A client that sees the connection close after handing over at
     * least this much may be seeing that; one that handed over less was stopped by something else.
     */
    private static final long DRAINED = 2 * 1024 * 1024;
    private static final int MESSAGE_CODE_POINTS = 300;

    private static final Pattern KEY = Pattern.compile("[!-~]{1,256}");
    private static final Pattern UUID =
            Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern HEX_64 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern INSTANT =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z");
    private static final Pattern SERVICE_CODE = Pattern.compile("[a-z_]{1,32}");
    private static final Pattern SERVICE_FIELD = Pattern.compile("[A-Za-z0-9_.\\[\\]]{1,64}");
    private static final Pattern DIGITS = Pattern.compile("[0-9]+");

    private static final String EARLY_CLOSE = "The service closes the connection like this when it refuses the key or"
            + " the hourly limit before reading a large upload; check WITNYX_API_KEY.";

    /** The receipt is read strictly: a duplicate member or anything after the object makes it unreadable. */
    private static final ObjectMapper STRICT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();
    /** An error answer is read leniently: it may come from a proxy or from Spring Boot's own error page. */
    private static final ObjectMapper LENIENT = new ObjectMapper();

    private final HttpClient client;
    private final String userAgent;
    private final Sleeper sleeper;
    private final AtomicBoolean closed = new AtomicBoolean();

    /** A client that sends with {@code client}, and closes it when it is closed itself. */
    public UploadClient(HttpClient client, String userAgent, Sleeper sleeper) {
        this.client = Objects.requireNonNull(client, "client");
        this.userAgent = Objects.requireNonNull(userAgent, "userAgent");
        this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
    }

    /**
     * The client of the command (rulings 7 and 18): HTTP/1.1, redirects never followed because a redirect would carry
     * the key, a 10-second connect timeout, the feeds' {@code User-Agent}, and the JDK's default proxy selector, except
     * for a loopback endpoint, which uses no proxy. It first clears the JDK's HTTP debug properties, so a debugging
     * option passed through {@code JAVA_TOOL_OPTIONS} cannot print the {@code Authorization} header into a CI log; for
     * the same reason it clears {@code javax.net.debug}, whose record dumps show the request's plain text, and
     * {@code jdk.internal.httpclient.disableHostnameVerification}, which would send the key to any TLS peer. The
     * clearing must stay before anything builds an HttpClient (ruling 18).
     */
    public static UploadClient create(String version, Sleeper sleeper, URI endpoint) {
        Objects.requireNonNull(version, "version");
        System.clearProperty("jdk.httpclient.HttpClient.log");
        System.clearProperty("jdk.internal.httpclient.debug");
        System.clearProperty("javax.net.debug");
        // Also turns off the check of the server's host name, which would let any trusted certificate receive the key.
        System.clearProperty("jdk.internal.httpclient.disableHostnameVerification");
        HttpClient.Builder builder = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(CONNECT_TIMEOUT);
        if (isLoopback(endpoint.getHost())) {
            builder.proxy(HttpClient.Builder.NO_PROXY);
        }
        return new UploadClient(builder.build(), "witnyx/" + version + " (+https://witnyx.dev)", sleeper);
    }

    /**
     * The upload endpoint of {@code base}: its scheme and authority followed by {@link #PATH}, joined as text, not
     * resolved (ruling 4). The command accepts only a base whose path is empty or {@code /}.
     *
     * @throws IllegalArgumentException when {@code base} has no scheme or no authority
     */
    public static URI endpoint(URI base) {
        if (base.getScheme() == null || base.getRawAuthority() == null) {
            throw new IllegalArgumentException("The service's address needs a scheme and a host.");
        }
        return URI.create(base.getScheme() + "://" + base.getRawAuthority() + PATH);
    }

    /**
     * Sends {@code body} to {@code endpoint} with {@code key}, retrying as ruling 7 says, and reads the answer as
     * ruling 8 says. The failures are all {@code WX-UPLOAD}. A wait is made only when it ends before the deadline,
     * leaving time for the next attempt; otherwise the last failure is the result. With no time left before the first
     * attempt, nothing is sent and the failure is {@code timeout}. An interrupt ends the attempts with a
     * {@code network} failure, and the thread's interrupt flag stays set.
     *
     * @throws IllegalArgumentException when {@code key} is not 1 to 256 printable ASCII characters; the command checks
     *                                  the key first, and the message never holds it
     * @throws IllegalStateException    when a request fails with something other than an I/O error: a bug, which the
     *                                  command reports as {@code internal}
     */
    public Outcome send(URI endpoint, String key, MultipartBody body, Deadline deadline) {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(body, "body");
        Objects.requireNonNull(deadline, "deadline");
        if (!KEY.matcher(key).matches()) {
            throw new IllegalArgumentException("The key is not 1 to 256 printable ASCII characters.");
        }
        String host = host(endpoint);
        UploadFailure last = null;
        int attempts = 0;
        while (true) {
            if (deadline.remaining(UNLIMITED).isZero()) {
                return new NotRecorded(last != null ? last : timedOut("Timed out before anything was sent to " + host,
                        host, deadline), attempts);
            }
            attempts++;
            Attempt attempt = attempt(endpoint, key, body, deadline, host, attempts);
            if (attempt.recorded()) {
                return new Recorded(attempt.receipt(), attempts);
            }
            last = attempt.failure();
            Duration wait = attempt.retryAfter();
            if (wait == null || attempts == MAX_ATTEMPTS || wait.compareTo(deadline.remaining(UNLIMITED)) >= 0) {
                return new NotRecorded(last, attempts);
            }
            try {
                sleeper.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return new NotRecorded(interrupted(host), attempts);
            }
        }
    }

    /**
     * Closes the {@link HttpClient}: a request still running, such as one whose attempt was cancelled, is stopped, and
     * the client's thread and connections end. Closing again does nothing. Send nothing after this.
     */
    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            client.shutdownNow();
            client.close();
        }
    }

    /** One attempt: recorded, with its receipt or null; or a failure and the wait before a retry (null: none). */
    private record Attempt(boolean recorded, Receipt receipt, UploadFailure failure, Duration retryAfter) {

        static Attempt recorded(Receipt receipt) {
            return new Attempt(true, receipt, null, null);
        }

        static Attempt failed(UploadFailure failure, Duration retryAfter) {
            return new Attempt(false, null, failure, retryAfter);
        }
    }

    private Attempt attempt(URI endpoint, String key, MultipartBody body, Deadline deadline, String host, int number) {
        Duration left = deadline.remaining(UNLIMITED);
        CountingPublisher publisher = new CountingPublisher(body.publisher());
        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .header("Authorization", "Bearer " + key)
                .header("Content-Type", body.contentType())
                .header("Accept", "application/json")
                .header("User-Agent", userAgent)
                // Expect: 100-continue (ruling 7, "A connection that closes early"): the service sends 100 Continue
                // only when it reads the body, so a refused key or the hourly limit is answered before any of it is
                // sent. The JDK waits 5 seconds for that answer, then sends the body anyway.
                .expectContinue(true)
                .POST(publisher)
                .build();
        CappedAnswer answer = new CappedAnswer();
        CompletableFuture<HttpResponse<byte[]>> future = client.sendAsync(request, answer);
        try {
            HttpResponse<byte[]> response = future.get(left.toMillis(), TimeUnit.MILLISECONDS);
            return answered(response.statusCode(), response.headers(), response.body(), host, key, number);
        } catch (TimeoutException e) {
            future.cancel(true);
            if (answer.status() != 0) {
                return answered(answer.status(), answer.headers(), null, host, key, number);
            }
            return Attempt.failed(timedOut("Timed out waiting for " + host, host, deadline), null);
        } catch (ExecutionException e) {
            if (answer.status() != 0) {
                // The response line arrived, so it decides, even though its body did not.
                return answered(answer.status(), answer.headers(), null, host, key, number);
            }
            return failed(cause(e), publisher.handedOver(), body.length(), host, number);
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            return Attempt.failed(interrupted(host), null);
        }
    }

    /** An attempt that got a response line: {@code answer} is its body, or null when it was not read. */
    private static Attempt answered(int status, HttpHeaders headers, byte[] answer, String host, String key,
                                    int number) {
        if (status == 201) {
            return Attempt.recorded(receipt(answer));
        }
        ServiceError error = status >= 400 && status < 600 ? ServiceError.read(answer) : ServiceError.NONE;
        String message = host + " answered HTTP " + status + error.describe() + ".";
        if (status == 429) {
            return Attempt.failed(failure(Reason.RATE_LIMITED, message,
                    "The service limits uploads: 60 an hour for each key, and only a few at a time. Upload again"
                            + " later; if the service names an unknown or revoked key, check WITNYX_API_KEY.", true,
                    status, error),
                    rateLimitWait(headers));
        }
        if (status >= 400 && status < 500) {
            return Attempt.failed(failure(Reason.REJECTED, message, rejectedHint(status, key, host), false, status,
                    error), null);
        }
        if (status >= 500 && status < 600) {
            // Only the contract's own 500 says that nothing was recorded; a proxy's 5xx may follow a recorded upload.
            boolean internal = status == 500 && "internal".equals(error.code());
            return Attempt.failed(failure(Reason.HTTP_STATUS, message, internal
                            ? "The service failed and recorded nothing; upload again later."
                            : "The service or a proxy in front of it failed; the service may have recorded the upload"
                                    + " anyway.", true, status, error),
                    internal ? backoff(number) : null);
        }
        String hint = status >= 300 && status < 400
                ? "Redirects are never followed, because they would carry the key; check the service's address."
                : "Check the service's address: the upload service answers 201 when it records an upload.";
        return Attempt.failed(failure(Reason.HTTP_STATUS, message, hint, false, status, error), null);
    }

    /** An attempt that got no response line, after {@code handedOver} of the body's {@code length} bytes. */
    private static Attempt failed(Throwable cause, long handedOver, long length, String host, int number) {
        if (cause instanceof HttpConnectTimeoutException || cause instanceof ConnectException) {
            return Attempt.failed(network("Could not connect to " + host + ".", reach(host)), backoff(number));
        }
        if (!(cause instanceof IOException)) {
            throw new IllegalStateException("The upload to " + host + " failed unexpectedly.", cause);
        }
        if (handedOver < length) {
            // The service cannot have recorded a body it did not get whole.
            SSLException tls = handedOver == 0 ? tls(cause) : null;
            if (tls != null) {
                return Attempt.failed(secureConnectionFailed(host, tls), null);
            }
            return Attempt.failed(closedEarly(host, handedOver), backoff(number));
        }
        return Attempt.failed(network("The connection to " + host
                        + " failed after the whole upload was sent, before an answer arrived.",
                "The service may have recorded the upload before the connection failed."), null);
    }

    /**
     * The failure of a connection that failed before the whole body was handed over, after {@code handedOver} bytes of
     * it. From 2 MiB on, the hint adds why the service may have closed it: a refused key or hourly limit (ruling 7, "A
     * connection that closes early"). A failure before that, such as a proxy that refused, has
     * nothing to do with the key, so its hint does not name it.
     */
    static UploadFailure closedEarly(String host, long handedOver) {
        return network("The connection to " + host + " failed before the whole upload was sent.",
                handedOver >= DRAINED ? reach(host) + " " + EARLY_CLOSE : reach(host));
    }

    /**
     * The failure of a secure connection that did not come up, before any byte of the body was handed over: the server
     * does not speak TLS, or its certificate is not one that this machine trusts for its name. It is {@code tls}, not
     * {@code network}, and running again unchanged fails the same way. The message names the class of {@code cause},
     * such as {@code javax.net.ssl.SSLHandshakeException}, but not its text, which can be long and comes from the
     * peer's certificate.
     */
    static UploadFailure secureConnectionFailed(String host, SSLException cause) {
        return new UploadFailure(Reason.TLS, ErrorCode.UPLOAD, "Could not make a secure connection to " + host + " ("
                + cause.getClass().getName() + ").", "Check that " + host + " speaks https, with a valid certificate"
                + " for its name from an authority that this machine trusts.", false, null, null, null);
    }

    /** The first {@link SSLException} in the chain of causes, or null when there is none. */
    private static SSLException tls(Throwable cause) {
        Throwable t = cause;
        for (int links = 0; t != null && links < 32; links++, t = t.getCause()) {
            if (t instanceof SSLException ssl) {
                return ssl;
            }
        }
        return null;
    }

    /** 1 second after the first attempt, 2 seconds after the second. */
    private static Duration backoff(int number) {
        return Duration.ofSeconds(1L << (number - 1));
    }

    /** The wait a 429 asks for: {@code Retry-After} up to 60 seconds, 5 seconds without a usable one, else null. */
    private static Duration rateLimitWait(HttpHeaders headers) {
        String value = headers.firstValue("Retry-After").map(String::strip).orElse("");
        if (!DIGITS.matcher(value).matches()) {
            return RATE_LIMIT_WAIT;
        }
        if (value.length() > 9 || Long.parseLong(value) > MAX_RETRY_AFTER) {
            return null;
        }
        return Duration.ofSeconds(Long.parseLong(value));
    }

    private static String rejectedHint(int status, String key, String host) {
        return switch (status) {
            case 401 -> {
                String prefix = prefix(key);
                yield (prefix == null ? "The service refused the key"
                        : "The service refused the key that starts with " + prefix)
                        + ": check WITNYX_API_KEY, and whether the key was revoked.";
            }
            case 404, 405 -> "Check the service's address: " + host + " has no upload endpoint at " + PATH + ".";
            case 413 -> "The upload is over one of the service's limits: at most 50 MiB for the SBOM, 8 MiB for the"
                    + " report and 64 KiB for the metadata, and a cap on the values each may hold. The service's"
                    + " message says which.";
            default -> "The service refused what this version of witnyx sent; upgrade witnyx if a newer"
                    + " version exists.";
        };
    }

    /**
     * The first 12 characters of an {@code wxk_} key, which the service stores and shows as the key's prefix (Global
     * Constraints); null for any other key, which is never shown in part.
     */
    private static String prefix(String key) {
        return key.startsWith("wxk_") && key.length() >= 12 ? key.substring(0, 12) : null;
    }

    private static String reach(String host) {
        return "Check that this machine can reach " + host + ".";
    }

    private static UploadFailure network(String message, String hint) {
        return new UploadFailure(Reason.NETWORK, ErrorCode.UPLOAD, message, hint, true, null, null, null);
    }

    private static UploadFailure interrupted(String host) {
        return network("The upload to " + host + " was interrupted.", null);
    }

    private static UploadFailure timedOut(String what, String host, Deadline deadline) {
        return new UploadFailure(Reason.TIMEOUT, ErrorCode.UPLOAD, what + ": " + deadline.exceededMessage() + ".",
                "Raise --timeout, or check that this machine can reach " + host + ".", true, null, null, null);
    }

    private static UploadFailure failure(Reason reason, String message, String hint, boolean retryable, int status,
                                         ServiceError error) {
        return new UploadFailure(reason, ErrorCode.UPLOAD, message, hint, retryable, status, error.code(),
                error.field());
    }

    /**
     * The endpoint's host, and {@code :port} when the URL names one: how messages name the service (ruling 4). Public,
     * because {@code UploadCommand}'s output lines name the service the same way.
     */
    public static String host(URI endpoint) {
        return endpoint.getPort() == -1 ? endpoint.getHost() : endpoint.getHost() + ":" + endpoint.getPort();
    }

    /** The cause the future failed with, without the JDK's wrappers. */
    private static Throwable cause(ExecutionException e) {
        Throwable cause = e.getCause() != null ? e.getCause() : e;
        while ((cause instanceof CompletionException || cause instanceof ExecutionException)
                && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }

    /**
     * Whether {@code host} is {@code localhost} in any letter case, or an IP
     * address literal (IPv6 in brackets or not) that is a loopback address, parsed and never resolved. This is the one
     * rule: {@code TestUrls.isLoopback} in {@code com.witnyx.cli} delegates here, and so does {@link ServerAddress}, so the URLs the command admits
     * as loopback are exactly the ones this client sends without a proxy.
     */
    public static boolean isLoopback(String host) {
        if (host == null) {
            return false;
        }
        if (host.equalsIgnoreCase("localhost")) {
            return true;
        }
        try {
            return InetAddress.ofLiteral(host).isLoopbackAddress();
        } catch (IllegalArgumentException e) {
            return false; // a name other than localhost
        }
    }

    /**
     * The receipt of a 201 answer, or null when the answer was not read or is not one the contract describes: not
     * strict JSON, a duplicate member, {@code uploadVersion} other than 1, or a member the CLI uses that is missing
     * or has another type or pattern. Members the CLI does not use, and unknown members, are not checked.
     */
    private static Receipt receipt(byte[] answer) {
        if (answer == null) {
            return null;
        }
        JsonNode root;
        try {
            root = STRICT.readTree(answer);
        } catch (IOException e) {
            return null;
        }
        if (root == null || !root.isObject()) {
            return null;
        }
        Long version = integer(root.get("uploadVersion"), 1, 1);
        String deploy = text(root.get("deploy"), UUID);
        String service = text(root.get("service"), UUID);
        String receivedAt = text(root.get("receivedAt"), INSTANT);
        JsonNode evidence = root.path("evidence");
        Long seq = integer(evidence.get("seq"), 1, Long.MAX_VALUE);
        String hash = text(evidence.get("hash"), HEX_64);
        String sbomSha256 = text(root.path("sbom").get("sha256"), HEX_64);
        Long gapsRecorded = integer(root.get("gapsRecorded"), 0, Integer.MAX_VALUE);
        if (version == null || deploy == null || service == null || receivedAt == null || !isInstant(receivedAt)
                || seq == null || hash == null || sbomSha256 == null || gapsRecorded == null) {
            return null;
        }
        return new Receipt(deploy, service, receivedAt, seq, hash, sbomSha256, gapsRecorded.intValue());
    }

    /** The string value of {@code node} when it is a string matching {@code pattern}, else null. */
    private static String text(JsonNode node, Pattern pattern) {
        return node != null && node.isTextual() && pattern.matcher(node.textValue()).matches() ? node.textValue()
                : null;
    }

    /** The value of {@code node} when it is an integer from {@code min} to {@code max}, else null. */
    private static Long integer(JsonNode node, long min, long max) {
        if (node == null || !node.isIntegralNumber() || !node.canConvertToLong()) {
            return null;
        }
        long value = node.longValue();
        return value >= min && value <= max ? value : null;
    }

    private static boolean isInstant(String text) {
        try {
            Instant.parse(text);
            return true;
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * The service's {@code error} member, read leniently, with a type check at every step: a Spring Boot error page
     * or a proxy's HTML gives no code and no exception (ruling 8). Each value is kept only when it is a string, and the
     * code and field only when they match their patterns. The message is outside text that is stored as well as
     * printed (in the upload document), so its control and format characters are replaced before it is kept.
     */
    private record ServiceError(String code, String message, String field) {

        static final ServiceError NONE = new ServiceError(null, null, null);

        static ServiceError read(byte[] answer) {
            if (answer == null) {
                return NONE;
            }
            JsonNode root;
            try {
                root = LENIENT.readTree(answer);
            } catch (IOException e) {
                return NONE;
            }
            JsonNode error = root == null ? null : root.get("error");
            if (error == null || !error.isObject()) {
                return NONE;
            }
            JsonNode message = error.get("message");
            return new ServiceError(text(error.get("code"), SERVICE_CODE),
                    message != null && message.isTextual() ? cut(clean(message.textValue())) : null,
                    text(error.get("field"), SERVICE_FIELD));
        }

        /** {@code " (code: message)"}, with what there is of the two, or nothing. */
        String describe() {
            if (code == null && message == null) {
                return "";
            }
            return " (" + (code == null ? message : message == null ? code : code + ": " + message) + ")";
        }

        /**
         * {@code text} with each control character (C0, DEL and C1) and each format character (the bidi controls and
         * the zero-width characters among them) replaced by {@code ?}, one for each code point: such characters could
         * move the cursor, colour a terminal or reorder what a reader sees. Printing still goes through
         * {@code TerminalText.safe}; this keeps the stored text clean too.
         */
        private static String clean(String text) {
            StringBuilder cleaned = new StringBuilder(text.length());
            text.codePoints().forEach(codePoint -> {
                int type = Character.getType(codePoint);
                if (type == Character.CONTROL || type == Character.FORMAT) {
                    cleaned.append('?');
                } else {
                    cleaned.appendCodePoint(codePoint);
                }
            });
            return cleaned.toString();
        }

        /** At most 300 code points, so a surrogate pair is never split. */
        private static String cut(String text) {
            return text.codePointCount(0, text.length()) <= MESSAGE_CODE_POINTS ? text
                    : text.substring(0, text.offsetByCodePoints(0, MESSAGE_CODE_POINTS));
        }
    }

    /**
     * The body publisher of one attempt. It counts the bytes it hands to the connection, so a failed attempt can tell
     * whether the whole body was handed over (ruling 7, "Counting the body"). A body that was not handed over whole
     * cannot have been recorded, so that attempt is retried. The count starts again when the client subscribes again.
     */
    private static final class CountingPublisher implements HttpRequest.BodyPublisher {

        private final HttpRequest.BodyPublisher body;
        private final AtomicLong handedOver = new AtomicLong();

        CountingPublisher(HttpRequest.BodyPublisher body) {
            this.body = body;
        }

        @Override
        public long contentLength() {
            return body.contentLength();
        }

        @Override
        public void subscribe(Flow.Subscriber<? super ByteBuffer> subscriber) {
            handedOver.set(0);
            body.subscribe(new Flow.Subscriber<ByteBuffer>() {
                @Override
                public void onSubscribe(Flow.Subscription subscription) {
                    subscriber.onSubscribe(subscription);
                }

                @Override
                public void onNext(ByteBuffer item) {
                    handedOver.addAndGet(item.remaining());
                    subscriber.onNext(item);
                }

                @Override
                public void onError(Throwable throwable) {
                    subscriber.onError(throwable);
                }

                @Override
                public void onComplete() {
                    subscriber.onComplete();
                }
            });
        }

        long handedOver() {
            return handedOver.get();
        }
    }

    /** The client's {@link HttpClient}, for tests of {@link #create}. */
    HttpClient httpClient() {
        return client;
    }
}
