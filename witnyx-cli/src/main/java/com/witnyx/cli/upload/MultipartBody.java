package com.witnyx.cli.upload;

import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.random.RandomGenerator;

/**
 * The body of an upload: {@code multipart/form-data} with the parts {@code metadata}, {@code sbom} and, when there is
 * one, {@code report}, in that order (upload contract, version 1; Plan U ruling 3). {@code sbom} and {@code report}
 * are file parts with the fixed file names {@code sbom} and {@code report.json}: without a file name the service's
 * servlet container treats a part as a form field, and form fields together may not exceed 72 KiB. The local paths
 * are never sent. Lines end in CRLF.
 *
 * <p>The body is assembled without copying the SBOM: the parts are kept as the caller's arrays, unchanged. Each part's
 * header and the closing delimiter are small arrays of their own. The JDK's byte-array publisher copies its array
 * when a request subscribes to it, so each attempt that sends the body copies each part once more while it runs.
 */
public final class MultipartBody {

    /**
     * How many boundaries are drawn before giving up. A part holds a new boundary only by chance, and 128 random bits
     * make that chance negligible, so the limit only stops a broken generator from looping without end.
     */
    private static final int MAX_DRAWS = 8;
    private static final HexFormat HEX = HexFormat.of();

    private final String boundary;
    private final List<byte[]> pieces;
    private final long length;

    private MultipartBody(String boundary, List<byte[]> pieces) {
        this.boundary = boundary;
        this.pieces = pieces;
        long total = 0;
        for (byte[] piece : pieces) {
            total += piece.length;
        }
        this.length = total;
    }

    /**
     * The body of {@code metadata}, {@code sbom} and {@code report}, which may be null. The boundary is
     * {@code witnyx-} and 32 lowercase hex characters: two {@code nextLong()} values from {@code random}, 16 hex
     * digits each. A part must not hold the delimiter {@code --} + boundary, so while one does, the boundary is
     * drawn again, at most 8 times in all. The boundary holds no CR or LF, so a false delimiter could only lie wholly
     * inside one part, where the search finds it.
     *
     * @throws IllegalStateException when all 8 boundaries occur in the parts
     */
    public static MultipartBody of(byte[] metadata, byte[] sbom, byte[] report, RandomGenerator random) {
        Objects.requireNonNull(metadata, "metadata");
        Objects.requireNonNull(sbom, "sbom");
        Objects.requireNonNull(random, "random");
        String boundary = draw(random, report == null ? List.of(metadata, sbom) : List.of(metadata, sbom, report));
        List<byte[]> pieces = new ArrayList<>();
        pieces.add(ascii("--" + boundary + "\r\n" + header("metadata", null, "application/json")));
        pieces.add(metadata);
        pieces.add(ascii("\r\n--" + boundary + "\r\n" + header("sbom", "sbom", "application/octet-stream")));
        pieces.add(sbom);
        if (report != null) {
            pieces.add(ascii("\r\n--" + boundary + "\r\n" + header("report", "report.json", "application/json")));
            pieces.add(report);
        }
        pieces.add(ascii("\r\n--" + boundary + "--\r\n"));
        return new MultipartBody(boundary, List.copyOf(pieces));
    }

    /** The boundary: {@code witnyx-} and 32 lowercase hex characters. */
    public String boundary() {
        return boundary;
    }

    /** The request's {@code Content-Type}: {@code multipart/form-data; boundary=<boundary>}. */
    public String contentType() {
        return "multipart/form-data; boundary=" + boundary;
    }

    /** The number of bytes in the body. */
    public long length() {
        return length;
    }

    /**
     * A new publisher of the whole body, one per attempt: byte-array publishers of the pieces, concatenated. Building it
     * copies nothing; the JDK copies each part when an attempt sends it. Its content length is {@link #length()}.
     */
    public HttpRequest.BodyPublisher publisher() {
        return HttpRequest.BodyPublishers.concat(pieces.stream()
                .map(HttpRequest.BodyPublishers::ofByteArray)
                .toArray(HttpRequest.BodyPublisher[]::new));
    }

    /** The whole body in one new array, for tests. */
    public byte[] toByteArray() {
        byte[] all = new byte[Math.toIntExact(length)];
        int at = 0;
        for (byte[] piece : pieces) {
            System.arraycopy(piece, 0, all, at, piece.length);
            at += piece.length;
        }
        return all;
    }

    private static String draw(RandomGenerator random, List<byte[]> parts) {
        for (int i = 0; i < MAX_DRAWS; i++) {
            String boundary = "witnyx-" + HEX.toHexDigits(random.nextLong()) + HEX.toHexDigits(random.nextLong());
            byte[] delimiter = ascii("--" + boundary);
            if (parts.stream().noneMatch(part -> contains(part, delimiter))) {
                return boundary;
            }
        }
        throw new IllegalStateException(
                "Every one of " + MAX_DRAWS + " multipart boundaries drawn occurs in the parts.");
    }

    /** Whether {@code bytes} holds {@code sought} anywhere. */
    private static boolean contains(byte[] bytes, byte[] sought) {
        for (int i = 0; i <= bytes.length - sought.length; i++) {
            if (bytes[i] == sought[0] && Arrays.equals(bytes, i, i + sought.length, sought, 0, sought.length)) {
                return true;
            }
        }
        return false;
    }

    private static String header(String name, String fileName, String contentType) {
        return "Content-Disposition: form-data; name=\"" + name + "\""
                + (fileName == null ? "" : "; filename=\"" + fileName + "\"") + "\r\n"
                + "Content-Type: " + contentType + "\r\n"
                + "\r\n";
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }
}
