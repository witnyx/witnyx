package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The body handler of an upload's answer: the status from the response line, and at most 64 KiB of any body. */
class CappedAnswerTest {

    private record Info(int statusCode, HttpHeaders headers, HttpClient.Version version)
            implements HttpResponse.ResponseInfo {
    }

    private static Info info(int status) {
        return new Info(status, HttpHeaders.of(Map.of("Retry-After", List.of("7")), (name, value) -> true),
                HttpClient.Version.HTTP_1_1);
    }

    /** Notes what the subscriber asks for; on cancel it fails the subscriber at once, as HTTP/2 does. */
    private static final class Subscription implements Flow.Subscription {

        private final HttpResponse.BodySubscriber<byte[]> subscriber;
        private long requested;
        private boolean cancelled;
        private boolean completeBeforeCancel;

        Subscription(HttpResponse.BodySubscriber<byte[]> subscriber) {
            this.subscriber = subscriber;
            subscriber.onSubscribe(this);
        }

        @Override
        public void request(long n) {
            requested = n;
        }

        @Override
        public void cancel() {
            cancelled = true;
            completeBeforeCancel = body(subscriber).isDone();
            subscriber.onError(new IOException("Stream 1 cancelled"));
        }
    }

    private static CompletableFuture<byte[]> body(HttpResponse.BodySubscriber<byte[]> subscriber) {
        return subscriber.getBody().toCompletableFuture();
    }

    private static List<ByteBuffer> bytes(int count, int value) {
        byte[] bytes = new byte[count];
        Arrays.fill(bytes, (byte) value);
        return List.of(ByteBuffer.wrap(bytes));
    }

    @Test
    void hasNoStatusAndNoHeadersBeforeTheResponseLine() {
        CappedAnswer answer = new CappedAnswer();

        assertThat(answer.status()).isZero();
        assertThat(answer.headers().map()).isEmpty();
    }

    @Test
    void recordsTheStatusAndHeadersTheMomentTheResponseLineArrives() {
        CappedAnswer answer = new CappedAnswer();

        answer.apply(info(201));

        // Not one byte of the body has arrived.
        assertThat(answer.status()).isEqualTo(201);
        assertThat(answer.headers().firstValue("Retry-After")).contains("7");
    }

    @Test
    void asksForTheWholeBodyAtOnce() {
        Subscription subscription = new Subscription(new CappedAnswer().apply(info(201)));

        assertThat(subscription.requested).isEqualTo(Long.MAX_VALUE);
    }

    @ParameterizedTest
    @ValueSource(ints = {201, 400, 429, 500})
    void keepsTheWholeBodyOfAnyStatus(int status) throws Exception {
        HttpResponse.BodySubscriber<byte[]> subscriber = new CappedAnswer().apply(info(status));
        new Subscription(subscriber);

        subscriber.onNext(bytes(3, 'a'));
        subscriber.onNext(bytes(2, 'b'));
        subscriber.onComplete();

        assertThat(body(subscriber).get()).isEqualTo("aaabb".getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void keepsABodyExactlyAsLargeAsTheCap() throws Exception {
        HttpResponse.BodySubscriber<byte[]> subscriber = new CappedAnswer().apply(info(201));
        Subscription subscription = new Subscription(subscriber);

        subscriber.onNext(bytes(UploadClient.ANSWER_CAP - 1, 'x'));
        subscriber.onNext(bytes(1, 'y'));
        subscriber.onComplete();

        assertThat(body(subscriber).get()).hasSize(UploadClient.ANSWER_CAP).endsWith((byte) 'y');
        assertThat(subscription.cancelled).isFalse();
    }

    @ParameterizedTest
    @ValueSource(ints = {201, 400})
    void aBodyOverTheCapCompletesUnreadBeforeItCancels(int status) throws Exception {
        HttpResponse.BodySubscriber<byte[]> subscriber = new CappedAnswer().apply(info(status));
        Subscription subscription = new Subscription(subscriber);

        subscriber.onNext(bytes(UploadClient.ANSWER_CAP, 'x'));
        subscriber.onNext(bytes(1, 'y'));

        // cancel() failed the subscriber at once, after the body was complete, so the failure changed nothing.
        assertThat(subscription.cancelled).isTrue();
        assertThat(subscription.completeBeforeCancel).isTrue();
        assertThat(body(subscriber).get()).isNull();
    }

    @Test
    void bytesThatComeAfterTheCapAreIgnored() throws Exception {
        HttpResponse.BodySubscriber<byte[]> subscriber = new CappedAnswer().apply(info(201));
        new Subscription(subscriber);

        subscriber.onNext(bytes(UploadClient.ANSWER_CAP + 1, 'x'));
        subscriber.onNext(bytes(5, 'y'));
        subscriber.onComplete();

        assertThat(body(subscriber).get()).isNull();
    }

    @Test
    void aBodyThatFailsLeavesTheStatusReadable() {
        CappedAnswer answer = new CappedAnswer();
        HttpResponse.BodySubscriber<byte[]> subscriber = answer.apply(info(201));
        new Subscription(subscriber);

        subscriber.onNext(bytes(10, 'x'));
        subscriber.onError(new IOException("EOF reached while reading"));

        assertThatThrownBy(() -> body(subscriber).get()).hasCauseInstanceOf(IOException.class);
        assertThat(answer.status()).isEqualTo(201);
    }
}
