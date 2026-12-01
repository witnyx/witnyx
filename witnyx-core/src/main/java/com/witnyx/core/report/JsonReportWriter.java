package com.witnyx.core.report;

import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.json.JsonOutput;

/**
 * Writes the versioned JSON report and the error document (schemas/report-v1.json, schemas/error-v1.json).
 * {@code new JsonReportWriter()} writes plain UTF-8, for files written with {@code --output json=PATH};
 * {@link #ascii()} writes ASCII only, for standard output (Plan 3B ruling 7). Both are pretty-printed and end with
 * {@link System#lineSeparator()}.
 */
public final class JsonReportWriter {

    private final boolean ascii;

    /** Plain UTF-8. */
    public JsonReportWriter() {
        this(false);
    }

    private JsonReportWriter(boolean ascii) {
        this.ascii = ascii;
    }

    /** A writer whose output is ASCII only; see {@link JsonOutput#write(Object, boolean)}. */
    public static JsonReportWriter ascii() {
        return new JsonReportWriter(true);
    }

    /** @throws com.witnyx.core.error.WitnyxException WX-INTERNAL when Jackson cannot write it */
    public String write(Report report) {
        return JsonOutput.write(report, ascii);
    }

    /** @throws com.witnyx.core.error.WitnyxException WX-INTERNAL when Jackson cannot write it */
    public String write(ErrorReport error) {
        return JsonOutput.write(error, ascii);
    }
}
