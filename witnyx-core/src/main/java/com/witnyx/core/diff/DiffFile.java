package com.witnyx.core.diff;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonFields;
import com.witnyx.core.sbom.SbomLoader;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;

/**
 * One file given to {@code witnyx diff}: an SBOM or a report that {@code check} wrote (Plan X1, decision 1). Which
 * one it is comes from the content, never from the name: a JSON object whose {@code schema} is a Witnyx document ID
 * is a Witnyx document, anything else is read as an SBOM.
 */
public sealed interface DiffFile permits SbomFile, ReportFile {

    /** The hint of every error about a file given to {@code diff}. */
    String FILE_HINT = "Give an SBOM, or a report that witnyx check wrote with --output json=FILE.";

    /** The path as the operator gave it. */
    String path();

    /** Reads {@code path}. A missing file is WX-SBOM-NOT-FOUND, an unreadable one WX-SBOM-PARSE. */
    static DiffFile read(Path path) {
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(path);
        } catch (NoSuchFileException e) {
            throw new WitnyxException(ErrorCode.SBOM_NOT_FOUND, "File not found: " + path, FILE_HINT, false);
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, "Could not read " + path + ": " + e.getMessage(),
                    FILE_HINT, false, e);
        }
        return read(bytes, path.toString());
    }

    /** Reads {@code bytes}, which {@code path} names in messages. */
    static DiffFile read(byte[] bytes, String path) {
        String head = new String(bytes, 0, Math.min(bytes.length, 64), StandardCharsets.UTF_8).stripLeading();
        if (head.startsWith(DiffFiles.BYTE_ORDER_MARK)) {
            head = head.substring(1).stripLeading();
        }
        if (head.startsWith("{")) {
            JsonNode root = DiffFiles.json(bytes, path);
            String schema = JsonFields.textOrNull(root, "schema");
            if (schema != null && schema.startsWith(DiffFiles.SCHEMA_PREFIX)) {
                return DiffFiles.document(root, schema, bytes, path);
            }
            if (!"CycloneDX".equals(JsonFields.textOrNull(root, "bomFormat")) && !root.has("spdxVersion")) {
                throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED,
                        path + " is neither an SBOM nor a Witnyx report.", FILE_HINT, false);
            }
        }
        return new SbomFile(path, new SbomLoader().load(bytes, path));
    }
}
