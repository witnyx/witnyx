package com.witnyx.core.diff;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Report;

import java.io.IOException;

/** What {@link DiffFile#read(byte[], String)} needs to tell a Witnyx document from an SBOM. */
final class DiffFiles {

    static final String BYTE_ORDER_MARK = Character.toString(0xFEFF);
    static final String SCHEMA_PREFIX = "https://witnyx.dev/schemas/";
    static final String ERROR_SCHEMA = "https://witnyx.dev/schemas/error/v1.json";
    static final String REPORT_PREFIX = "https://witnyx.dev/schemas/report/";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private DiffFiles() {
    }

    /** The JSON object in {@code bytes}; anything else is WX-SBOM-PARSE. */
    static JsonNode json(byte[] bytes, String path) {
        try {
            JsonNode root = MAPPER.readTree(bytes);
            if (root != null && root.isObject()) {
                return root;
            }
        } catch (IOException e) {
            String reason = String.valueOf(e.getMessage()).lines().findFirst().orElse("");
            throw new WitnyxException(ErrorCode.SBOM_PARSE, path + " is not valid JSON: " + reason,
                    DiffFile.FILE_HINT, false, e);
        }
        throw new WitnyxException(ErrorCode.SBOM_PARSE, path + " is not a JSON object.", DiffFile.FILE_HINT, false);
    }

    /** A Witnyx document: a report v1 is read, anything else is WX-SBOM-UNSUPPORTED. */
    static ReportFile document(JsonNode root, String schema, byte[] bytes, String path) {
        if (Report.SCHEMA.equals(schema)) {
            return ReportFile.read(root, bytes, path);
        }
        if (ERROR_SCHEMA.equals(schema)) {
            throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED, path + " is a Witnyx error document, not a "
                    + "report: the check that wrote it could not run.", DiffFile.FILE_HINT, false);
        }
        if (schema.startsWith(REPORT_PREFIX)) {
            throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED, path + " is a Witnyx report of a version this "
                    + "witnyx cannot read: " + schema + ".",
                    "Compare it with the witnyx version that wrote it, or a later one.", false);
        }
        throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED, path + " is a Witnyx document, but not a report: "
                + schema + ".", DiffFile.FILE_HINT, false);
    }
}
