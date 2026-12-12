package com.witnyx.core.sbom;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonFields;

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/** Reads an SBOM file, detects its format and returns the format-independent model. */
public final class SbomLoader {

    /** How to make an SBOM. SbomDiscovery's not-found hint ends with it too. */
    public static final String GENERATE_HINT = "Generate one after building, for example: syft dir:. -o cyclonedx-json@1.6=bom.json";
    /**
     * The most bytes read from an SBOM that Witnyx finds in the repository or reads for an agent: 256 MiB, far
     * above real SBOMs (audit 2026-12-02). A path or standard input the operator gives has no limit, since it may be
     * a pipe whose size is not known.
     */
    public static final long MAX_FOUND_BYTES = 256L * 1024 * 1024;
    /**
     * The most values one SBOM may hold (issue #19): JSON tokens (names, values and brackets), or XML elements,
     * attributes, namespace declarations and pieces of text. The document's tree is built as it is read, so it never
     * holds more: a JSON document of empty objects would otherwise need about 33 bytes of memory for each byte read.
     * Real SBOMs take about 22 bytes for each JSON token and 17 for each XML value, so they reach this at about 350 MB
     * of JSON or 270 MB of XML, past the limit on a found SBOM.
     */
    public static final long MAX_VALUES = 16_000_000;
    /** The most characters of one value: a JSON string, an XML attribute value, or an element's text (issue #19). */
    public static final int MAX_VALUE_LENGTH = 20_000_000;
    private static final long MEBIBYTE = 1024L * 1024;
    private static final String TOO_MANY_HINT = "A real SBOM holds far fewer; check the tool that wrote the file.";
    private static final String TOO_LONG_HINT =
            "A real SBOM's values are far shorter; check the tool that wrote the file.";

    private final ObjectMapper mapper;
    private final long maxFoundBytes;
    private final long maxValues;
    private final int maxValueLength;
    private final SbomHints hints;

    public SbomLoader() {
        this(SbomHints.COMMAND_LINE);
    }

    /**
     * With the caller's hints for an SBOM in the repository that is not read (issue #9). An MCP tool's hints never
     * offer - for standard input.
     */
    public SbomLoader(SbomHints hints) {
        this(MAX_FOUND_BYTES, hints);
    }

    /** With another limit for found SBOMs, so a test need not write 256 MiB. */
    SbomLoader(long maxFoundBytes) {
        this(maxFoundBytes, SbomHints.COMMAND_LINE);
    }

    SbomLoader(long maxFoundBytes, SbomHints hints) {
        this(maxFoundBytes, hints, MAX_VALUES, MAX_VALUE_LENGTH);
    }

    private SbomLoader(long maxFoundBytes, SbomHints hints, long maxValues, int maxValueLength) {
        this.maxFoundBytes = maxFoundBytes;
        this.hints = Objects.requireNonNull(hints, "hints");
        this.maxValues = maxValues;
        this.maxValueLength = maxValueLength;
        this.mapper = new ObjectMapper(JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxTokenCount(maxValues)
                        .maxStringLength(maxValueLength)
                        .build())
                .build());
    }

    /** With other limits on an SBOM's values, so a test need not write 16 million of them. */
    static SbomLoader limitedTo(long maxValues, int maxValueLength) {
        return new SbomLoader(MAX_FOUND_BYTES, SbomHints.COMMAND_LINE, maxValues, maxValueLength);
    }

    public Sbom load(Path path) {
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(path);
        } catch (NoSuchFileException e) {
            throw new WitnyxException(ErrorCode.SBOM_NOT_FOUND, "SBOM file not found: " + path, GENERATE_HINT, false);
        } catch (IOException e) {
            throw unreadable(path, e);
        }
        return load(bytes, path.toString());
    }

    /**
     * Reads an SBOM that {@code check} found in the repository, the way ConfigLoader reads .witnyx.yml (Plan 4A
     * ruling 6): only when its real path is a regular file inside the real path of {@code repoDir}, and then through
     * that real path, without following links. A link put in place of the file, or of a folder on the way to it,
     * after the search therefore cannot lead outside the repository. A file larger than {@link #MAX_FOUND_BYTES} is
     * not read. A path the operator names is read with {@link #load(Path)}.
     */
    public Sbom loadFromRepository(Path repoDir, Path file) {
        Path realRepo;
        Path real;
        try {
            realRepo = repoDir.toRealPath();
            real = file.toRealPath();
        } catch (NoSuchFileException e) {
            throw new WitnyxException(ErrorCode.SBOM_NOT_FOUND, "SBOM file not found: " + file, GENERATE_HINT,
                    false);
        } catch (IOException e) {
            throw unreadable(file, e);
        }
        if (!real.startsWith(realRepo)) {
            throw notRead(file, "resolves outside the repository");
        }
        if (!Files.isRegularFile(real, LinkOption.NOFOLLOW_LINKS)) {
            throw notRead(file, "is not a regular file");
        }
        byte[] bytes;
        // The real path had no links in it at the check. NOFOLLOW_LINKS refuses a link put in place of the file since;
        // a parent folder swapped for a link is still followed (docs/security-notes.md).
        try (InputStream in = Channels.newInputStream(
                Files.newByteChannel(real, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)))) {
            bytes = in.readNBytes((int) Math.min(maxFoundBytes + 1, Integer.MAX_VALUE - 8));
        } catch (IOException e) {
            throw unreadable(file, e);
        }
        if (bytes.length > maxFoundBytes) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, file + " is larger than " + size(maxFoundBytes)
                    + ", so it was not read.", hints.tooLarge(size(maxFoundBytes)), false);
        }
        return load(bytes, file.toString());
    }

    public Sbom load(byte[] bytes, String sourceName) {
        if (isEmpty(bytes)) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, sourceName + " is empty.",
                    "Check that the SBOM is written completely before Witnyx reads it.", false);
        }
        String sha256 = sha256(bytes);
        // The first byte after the byte order mark and white space, however much white space there is.
        if (bytes[firstContent(bytes)] == '<') {
            return requireComponents(new CycloneDxXmlReader(maxValues, maxValueLength).read(bytes, sourceName, sha256),
                    sourceName);
        }
        JsonNode root = readJson(bytes, sourceName);
        Sbom sbom;
        if ("CycloneDX".equals(JsonFields.textOrNull(root, "bomFormat"))) {
            sbom = new CycloneDxJsonReader().read(root, sha256);
        } else if (root.has("spdxVersion")) {
            String version = JsonFields.textOrNull(root, "spdxVersion");
            if (!"SPDX-2.2".equals(version) && !"SPDX-2.3".equals(version)) {
                throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED,
                        sourceName + " uses " + version + ", which is not supported.",
                        "Export the SBOM as SPDX 2.3 JSON or CycloneDX JSON.", false);
            }
            sbom = new SpdxJsonReader().read(root, sha256);
        } else {
            throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED,
                    sourceName + " is neither CycloneDX nor SPDX JSON.",
                    "Expected a top-level \"bomFormat\": \"CycloneDX\" or \"spdxVersion\" field.", false);
        }
        return requireComponents(sbom, sourceName);
    }

    private JsonNode readJson(byte[] bytes, String sourceName) {
        JsonNode root;
        try {
            root = mapper.readTree(bytes);
        } catch (StreamConstraintsException e) {
            // Jackson names the limit only in its message, which holds numbers and never text from the file.
            String limit = e.getOriginalMessage();
            if (limit.startsWith("Token count")) {
                throw tooManyValues(sourceName + " holds more than " + count(maxValues)
                        + " JSON tokens (names, values and brackets), so it was not read.");
            }
            if (limit.startsWith("String value length")) {
                throw valueTooLong(sourceName, maxValueLength);
            }
            throw new WitnyxException(ErrorCode.SBOM_PARSE, JsonFields.notValidJson(sourceName, e),
                    "Check that the file is a complete CycloneDX or SPDX JSON document.", false, e);
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, JsonFields.notValidJson(sourceName, e),
                    "Check that the file is a complete CycloneDX or SPDX JSON document.", false, e);
        }
        if (root == null || !root.isObject()) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, sourceName + " is not a JSON object.",
                    "Check that the file is a complete CycloneDX or SPDX JSON document.", false);
        }
        return root;
    }

    /** Nothing but an optional UTF-8 byte order mark and ASCII whitespace (Plan 4A ruling 4). */
    private static boolean isEmpty(byte[] bytes) {
        return firstContent(bytes) == bytes.length;
    }

    /** The index of the first byte after an optional UTF-8 byte order mark and ASCII whitespace. */
    private static int firstContent(byte[] bytes) {
        int i = bytes.length >= 3 && (bytes[0] & 0xFF) == 0xEF && (bytes[1] & 0xFF) == 0xBB
                && (bytes[2] & 0xFF) == 0xBF ? 3 : 0;
        while (i < bytes.length && (bytes[i] == ' ' || bytes[i] == '\t' || bytes[i] == '\n' || bytes[i] == '\r')) {
            i++;
        }
        return i;
    }

    /** An SBOM of more values than the limit (issue #19), in the words of {@code message}. */
    static WitnyxException tooManyValues(String message) {
        return new WitnyxException(ErrorCode.SBOM_PARSE, message, TOO_MANY_HINT, false);
    }

    /** An SBOM with a value longer than {@code maxValueLength} characters (issue #19). */
    static WitnyxException valueTooLong(String sourceName, int maxValueLength) {
        return new WitnyxException(ErrorCode.SBOM_PARSE, sourceName + " holds a value longer than "
                + count(maxValueLength) + " characters, so it was not read.", TOO_LONG_HINT, false);
    }

    /** A number with its thousands grouped, as in 16,000,000. */
    static String count(long n) {
        return String.format(Locale.ROOT, "%,d", n);
    }

    /** {@code bytes} as whole MiB when it is a multiple of one, else in bytes. */
    private static String size(long bytes) {
        return bytes % MEBIBYTE == 0 ? bytes / MEBIBYTE + " MiB" : bytes + " bytes";
    }

    private static WitnyxException unreadable(Path file, IOException e) {
        return new WitnyxException(ErrorCode.SBOM_PARSE, "Could not read " + file + ": " + e.getMessage(),
                "Check that the path points to a readable SBOM file.", false, e);
    }

    /** A found SBOM that is not read. The message names the path only, never anything read from the file. */
    private WitnyxException notRead(Path file, String why) {
        return new WitnyxException(ErrorCode.SBOM_NOT_FOUND, file + " " + why + ", so it was not read.",
                hints.notRead(), false);
    }

    private static Sbom requireComponents(Sbom sbom, String sourceName) {
        if (sbom.components().isEmpty()) {
            throw new WitnyxException(ErrorCode.SBOM_EMPTY, sourceName + " lists no components.",
                    "SBOMs created before the build often miss dependencies. " + GENERATE_HINT, false);
        }
        return sbom;
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available", e);
        }
    }
}
