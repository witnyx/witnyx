package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonFields;

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Set;

/** Reads an SBOM file, detects its format and returns the format-independent model. */
public final class SbomLoader {

    /** How to make an SBOM. SbomDiscovery's not-found hint ends with it too. */
    public static final String GENERATE_HINT = "Generate one after building, for example: syft dir:. -o cyclonedx-json@1.6=bom.json";
    private static final String BYTE_ORDER_MARK = "\uFEFF";

    private final ObjectMapper mapper = new ObjectMapper();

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
     * after the search therefore cannot lead outside the repository. A path the operator names is read with
     * {@link #load(Path)}.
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
            bytes = in.readAllBytes();
        } catch (IOException e) {
            throw unreadable(file, e);
        }
        return load(bytes, file.toString());
    }

    public Sbom load(byte[] bytes, String sourceName) {
        if (isEmpty(bytes)) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, sourceName + " is empty.",
                    "Check that the SBOM is written completely before Witnyx reads it.", false);
        }
        String head = new String(bytes, 0, Math.min(bytes.length, 512), StandardCharsets.UTF_8).stripLeading();
        if (head.startsWith(BYTE_ORDER_MARK)) {
            head = head.substring(1).stripLeading();
        }
        String sha256 = sha256(bytes);
        if (head.startsWith("<")) {
            return requireComponents(new CycloneDxXmlReader().read(bytes, sourceName, sha256), sourceName);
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
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, sourceName + " is not valid JSON: " + e.getMessage(),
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
        int start = bytes.length >= 3 && (bytes[0] & 0xFF) == 0xEF && (bytes[1] & 0xFF) == 0xBB
                && (bytes[2] & 0xFF) == 0xBF ? 3 : 0;
        for (int i = start; i < bytes.length; i++) {
            byte b = bytes[i];
            if (b != ' ' && b != '\t' && b != '\n' && b != '\r') {
                return false;
            }
        }
        return true;
    }

    private static WitnyxException unreadable(Path file, IOException e) {
        return new WitnyxException(ErrorCode.SBOM_PARSE, "Could not read " + file + ": " + e.getMessage(),
                "Check that the path points to a readable SBOM file.", false, e);
    }

    /** A found SBOM that is not read. The message names the path only, never anything read from the file. */
    private static WitnyxException notRead(Path file, String why) {
        return new WitnyxException(ErrorCode.SBOM_NOT_FOUND, file + " " + why + ", so it was not read.",
                "A found SBOM is read only when it is a regular file inside the repository. Pass the SBOM's path, "
                        + "or - to read it from standard input.", false);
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
