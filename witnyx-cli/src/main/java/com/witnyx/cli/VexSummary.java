package com.witnyx.cli;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import java.util.List;

/**
 * What {@code witnyx vex export} and {@code witnyx vex import} print in agent mode, described by vex-v1.json (Plan
 * X3, decision 17). {@code document} is set by export when it wrote the file; {@code source} by import.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({"schema", "command", "file", "written", "document", "source", "statements", "skipped",
        "nextActions"})
record VexSummary(String schema, String command, String file, boolean written, Document document, Source source,
                  List<Statement> statements, List<Skipped> skipped, List<String> nextActions) {

    static final String SCHEMA = "https://witnyx.dev/schemas/vex/v1.json";

    /** The exported OpenVEX document. */
    @JsonPropertyOrder({"id", "author", "product"})
    record Document(String id, String author, String product) {
    }

    /** The imported document: the file as given, its format, and its ID and author when it has them. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({"file", "format", "id", "author"})
    record Source(String file, String format, String id, String author) {
    }

    /**
     * An exported statement ({@code components}, {@code justification}, {@code note}) or an entry import adds
     * ({@code component} and all the rest).
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({"id", "component", "components", "justification", "note", "assessedBy", "expires"})
    record Statement(String id, String component, List<String> components, String justification, String note,
                     String assessedBy, String expires) {
    }

    /** A left-out entry or a skipped statement, with the reason. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({"id", "component", "reason"})
    record Skipped(String id, String component, String reason) {
    }
}
