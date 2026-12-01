package com.witnyx.cli.upload;

import java.io.ByteArrayOutputStream;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

/**
 * The body handler of an upload's answer (Plan U ruling 7, "Answers"). One is made for each attempt.
 *
 * <p>It records the response line's status and headers the moment they arrive, before any of the body. A {@code 201}
 * means the service recorded the upload, so the client must know it even when the body then fails or runs out of
 * time: otherwise a recorded deploy would be remembered as a failure and uploaded again.
 *
 * <p>It keeps at most {@link UploadClient#ANSWER_CAP} bytes, whatever the status. Every answer of the contract is
 * small JSON, so a larger one is not the service's and is not read at all: its body is {@code null}. On overflow it
 * completes first, then cancels, in the order of core's {@code HttpTransport.CappedBody} (Plan 4A ruling 7): over
 * HTTP/2 {@code cancel()} fails the subscriber at once, and that failure must not win over this outcome.
 */
final class CappedAnswer implements HttpResponse.BodyHandler<byte[]> {

    private static final HttpHeaders NONE = HttpHeaders.of(Map.of(), (name, value) -> true);

    private volatile HttpResponse.ResponseInfo info;

    @Override
    public HttpResponse.BodySubscriber<byte[]> apply(HttpResponse.ResponseInfo responseInfo) {
        info = responseInfo;
        return new Capped();
    }

    /** The status of the response line; 0 until it has arrived. */
    int status() {
        HttpResponse.ResponseInfo seen = info;
        return seen == null ? 0 : seen.statusCode();
    }

    /** The headers that came with the response line; none until it has arrived. */
    HttpHeaders headers() {
        HttpResponse.ResponseInfo seen = info;
        return seen == null ? NONE : seen.headers();
    }

    /** Collects the body up to the cap; completes with {@code null} when the body is larger. */
    private static final class Capped implements HttpResponse.BodySubscriber<byte[]> {

        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> body = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private long received;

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
                if (received > UploadClient.ANSWER_CAP) {
                    // Complete first, then cancel (see the class comment).
                    body.complete(null);
                    subscription.cancel();
                    return;
                }
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                bytes.writeBytes(chunk);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            body.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            body.complete(bytes.toByteArray());
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return body;
        }
    }
}
