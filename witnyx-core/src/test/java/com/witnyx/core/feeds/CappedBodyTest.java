package com.witnyx.core.feeds;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The body subscriber on its own, with the cancel behaviour of HTTP/2 (which StubHttpServer does not speak). */
class CappedBodyTest {

    /** As in HTTP/2: cancel() fails the subscriber at once, before the caller's next line runs. */
    private static Flow.Subscription http2(HttpTransport.CappedBody subscriber) {
        return new Flow.Subscription() {
            @Override
            public void request(long n) {
            }

            @Override
            public void cancel() {
                subscriber.onError(new IOException("Stream 1 cancelled"));
            }
        };
    }

    private static List<ByteBuffer> bytes(int count) {
        return List.of(ByteBuffer.wrap(new byte[count]));
    }

    @Test
    void aSuccessBodyOverTheCapFailsWithTooLargeEvenWhenCancelFailsTheSubscriber() {
        HttpTransport.CappedBody body = new HttpTransport.CappedBody(4, true);
        body.onSubscribe(http2(body));

        body.onNext(bytes(5));

        assertThatThrownBy(() -> body.getBody().toCompletableFuture().get())
                .hasCauseInstanceOf(HttpTransport.TooLarge.class);
    }

    @Test
    void anErrorBodyOverTheCapCompletesEmptyEvenWhenCancelFailsTheSubscriber() throws Exception {
        HttpTransport.CappedBody body = new HttpTransport.CappedBody(4, false);
        body.onSubscribe(http2(body));

        body.onNext(bytes(5));

        assertThat(body.getBody().toCompletableFuture().get()).isEmpty();
    }
}
