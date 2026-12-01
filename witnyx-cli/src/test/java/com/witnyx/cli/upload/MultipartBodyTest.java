package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.util.SplittableRandom;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.random.RandomGenerator;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The multipart body: its exact bytes, its boundary, and its publisher (upload contract, version 1). */
class MultipartBodyTest {

    private static final long A = 0x0123456789abcdefL;
    private static final long B = 0xfedcba9876543210L;
    private static final String FIRST = "witnyx-0123456789abcdeffedcba9876543210";
    private static final String SECOND = "witnyx-11111111111111112222222222222222";
    private static final byte[] METADATA = ascii("{\"uploadVersion\":1}");
    private static final byte[] SBOM = ascii("{\"bomFormat\":\"CycloneDX\"}");
    private static final byte[] REPORT = ascii("{\"schema\":\"https://witnyx.dev/schemas/report/v1.json\"}");

    /** A generator that returns the given longs in order, so the test knows each boundary in advance. */
    private static final class ScriptedRandom implements RandomGenerator {

        private final long[] longs;
        private int next;

        ScriptedRandom(long... longs) {
            this.longs = longs;
        }

        @Override
        public long nextLong() {
            if (next == longs.length) {
                throw new AssertionError("the script has no more longs");
            }
            return longs[next++];
        }

        int used() {
            return next;
        }
    }

    private static byte[] ascii(String text) {
        return text.getBytes(US_ASCII);
    }

    /** The boundary the body draws from the longs {@code high} and {@code low}. */
    private static String boundary(long high, long low) {
        return "witnyx-" + String.format("%016x%016x", high, low);
    }

    /** The bytes a subscriber receives from {@code publisher}. */
    private static byte[] published(HttpRequest.BodyPublisher publisher) throws Exception {
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        CompletableFuture<byte[]> done = new CompletableFuture<>();
        publisher.subscribe(new Flow.Subscriber<ByteBuffer>() {
            @Override
            public void onSubscribe(Flow.Subscription subscription) {
                subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(ByteBuffer item) {
                byte[] bytes = new byte[item.remaining()];
                item.get(bytes);
                received.writeBytes(bytes);
            }

            @Override
            public void onError(Throwable throwable) {
                done.completeExceptionally(throwable);
            }

            @Override
            public void onComplete() {
                done.complete(received.toByteArray());
            }
        });
        return done.get(10, TimeUnit.SECONDS);
    }

    @Test
    void writesTheMetadataAndTheSbomPartsExactly() {
        MultipartBody body = MultipartBody.of(METADATA, SBOM, null, new ScriptedRandom(A, B));

        assertThat(new String(body.toByteArray(), ISO_8859_1)).isEqualTo(""
                + "--" + FIRST + "\r\n"
                + "Content-Disposition: form-data; name=\"metadata\"\r\n"
                + "Content-Type: application/json\r\n"
                + "\r\n"
                + "{\"uploadVersion\":1}\r\n"
                + "--" + FIRST + "\r\n"
                + "Content-Disposition: form-data; name=\"sbom\"; filename=\"sbom\"\r\n"
                + "Content-Type: application/octet-stream\r\n"
                + "\r\n"
                + "{\"bomFormat\":\"CycloneDX\"}\r\n"
                + "--" + FIRST + "--\r\n");
    }

    @Test
    void writesTheReportPartLastWhenThereIsOne() {
        MultipartBody body = MultipartBody.of(METADATA, SBOM, REPORT, new ScriptedRandom(A, B));

        assertThat(new String(body.toByteArray(), ISO_8859_1)).isEqualTo(""
                + "--" + FIRST + "\r\n"
                + "Content-Disposition: form-data; name=\"metadata\"\r\n"
                + "Content-Type: application/json\r\n"
                + "\r\n"
                + "{\"uploadVersion\":1}\r\n"
                + "--" + FIRST + "\r\n"
                + "Content-Disposition: form-data; name=\"sbom\"; filename=\"sbom\"\r\n"
                + "Content-Type: application/octet-stream\r\n"
                + "\r\n"
                + "{\"bomFormat\":\"CycloneDX\"}\r\n"
                + "--" + FIRST + "\r\n"
                + "Content-Disposition: form-data; name=\"report\"; filename=\"report.json\"\r\n"
                + "Content-Type: application/json\r\n"
                + "\r\n"
                + "{\"schema\":\"https://witnyx.dev/schemas/report/v1.json\"}\r\n"
                + "--" + FIRST + "--\r\n");
    }

    @Test
    void passesBinarySbomBytesThroughUnchanged() {
        byte[] sbom = {(byte) 0xFF, 0x00, (byte) 0xFE, 0x0D, 0x0A, 0x2D, 0x2D, (byte) 0x80, (byte) 0xC3};
        ByteArrayOutputStream expected = new ByteArrayOutputStream();
        expected.writeBytes(ascii("--" + FIRST + "\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
                + "Content-Type: application/json\r\n\r\n{\"uploadVersion\":1}\r\n--" + FIRST + "\r\n"
                + "Content-Disposition: form-data; name=\"sbom\"; filename=\"sbom\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n"));
        expected.writeBytes(sbom);
        expected.writeBytes(ascii("\r\n--" + FIRST + "--\r\n"));

        MultipartBody body = MultipartBody.of(METADATA, sbom, null, new ScriptedRandom(A, B));

        assertThat(body.toByteArray()).isEqualTo(expected.toByteArray());
    }

    @Test
    void theContentTypeNamesTheBoundary() {
        MultipartBody body = MultipartBody.of(METADATA, SBOM, null, new ScriptedRandom(A, B));

        assertThat(body.boundary()).isEqualTo(FIRST);
        assertThat(body.contentType()).isEqualTo("multipart/form-data; boundary=" + FIRST);
    }

    @Test
    void theBoundaryIsWitnyxAnd32LowercaseHexCharactersFromAnyGenerator() {
        MultipartBody body = MultipartBody.of(METADATA, SBOM, null, new SplittableRandom(20261118L));

        assertThat(body.boundary()).matches("witnyx-[0-9a-f]{32}").hasSize(39);
    }

    @Test
    void theLengthIsTheNumberOfBytesWithAndWithoutAReport() {
        MultipartBody withoutReport = MultipartBody.of(METADATA, SBOM, null, new ScriptedRandom(A, B));
        MultipartBody withReport = MultipartBody.of(METADATA, SBOM, REPORT, new ScriptedRandom(A, B));

        assertThat(withoutReport.length()).isEqualTo(withoutReport.toByteArray().length).isEqualTo(366);
        assertThat(withReport.length()).isEqualTo(withReport.toByteArray().length);
    }

    @Test
    void thePublisherDeliversExactlyTheBodyAndKnowsItsLength() throws Exception {
        MultipartBody body = MultipartBody.of(METADATA, SBOM, REPORT, new ScriptedRandom(A, B));

        HttpRequest.BodyPublisher publisher = body.publisher();

        assertThat(publisher.contentLength()).isEqualTo(body.length());
        assertThat(published(publisher)).isEqualTo(body.toByteArray());
    }

    @Test
    void eachPublisherDeliversTheWholeBodyAgainForAnotherAttempt() throws Exception {
        byte[] sbom = {(byte) 0xFF, 0x00, (byte) 0xFE};
        MultipartBody body = MultipartBody.of(METADATA, sbom, null, new ScriptedRandom(A, B));

        assertThat(published(body.publisher())).isEqualTo(body.toByteArray());
        assertThat(published(body.publisher())).isEqualTo(body.toByteArray());
    }

    @ParameterizedTest
    @ValueSource(strings = {"metadata", "sbom", "report"})
    void aBoundaryThatOccursInAPartIsDrawnAgain(String part) {
        byte[] clash = ascii("before --" + FIRST + " after");
        ScriptedRandom random = new ScriptedRandom(A, B, 0x1111111111111111L, 0x2222222222222222L);

        MultipartBody body = MultipartBody.of(part.equals("metadata") ? clash : METADATA,
                part.equals("sbom") ? clash : SBOM, part.equals("report") ? clash : REPORT, random);

        assertThat(body.boundary()).isEqualTo(SECOND);
        assertThat(random.used()).isEqualTo(4);
    }

    @Test
    void theBoundaryWithoutTheLeadingDashesIsNoDelimiterAndIsKept() {
        ScriptedRandom random = new ScriptedRandom(A, B);

        MultipartBody body = MultipartBody.of(METADATA, ascii("before -" + FIRST + " after"), null, random);

        assertThat(body.boundary()).isEqualTo(FIRST);
        assertThat(random.used()).isEqualTo(2);
    }

    @Test
    void theEighthDrawIsTheLastThatCanSucceed() {
        StringBuilder sbom = new StringBuilder();
        for (long i = 0; i < 7; i++) {
            sbom.append("--").append(boundary(i, i)).append('\n');
        }
        ScriptedRandom random = new ScriptedRandom(0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7);

        MultipartBody body = MultipartBody.of(METADATA, ascii(sbom.toString()), null, random);

        assertThat(body.boundary()).isEqualTo(boundary(7, 7));
        assertThat(random.used()).isEqualTo(16);
    }

    @Test
    void eightDrawsThatAllOccurAreAnIllegalState() {
        StringBuilder sbom = new StringBuilder();
        for (long i = 0; i < 9; i++) {
            sbom.append("--").append(boundary(i, i)).append('\n');
        }
        ScriptedRandom random = new ScriptedRandom(0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8);

        assertThatThrownBy(() -> MultipartBody.of(METADATA, ascii(sbom.toString()), null, random))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("Every one of 8 multipart boundaries drawn occurs in the parts.");
        assertThat(random.used()).isEqualTo(16);
    }

    @Test
    void needsTheMetadataTheSbomAndAGenerator() {
        assertThatThrownBy(() -> MultipartBody.of(null, SBOM, null, new ScriptedRandom(A, B)))
                .isInstanceOf(NullPointerException.class).hasMessage("metadata");
        assertThatThrownBy(() -> MultipartBody.of(METADATA, null, null, new ScriptedRandom(A, B)))
                .isInstanceOf(NullPointerException.class).hasMessage("sbom");
        assertThatThrownBy(() -> MultipartBody.of(METADATA, SBOM, null, null))
                .isInstanceOf(NullPointerException.class).hasMessage("random");
    }
}
