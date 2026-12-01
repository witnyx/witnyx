package com.witnyx.cli.upload;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * The upload document, {@value #SCHEMA} (Plan U ruling 12): what one run of {@code witnyx upload} sent and what
 * came of it. Agent mode prints it as the only document on standard output.
 *
 * <p>It is built with Jackson's tree model, member by member in the schema's order, not from records, so the native
 * binary needs no reflection metadata for it. A member whose value the run never learned is left out, never
 * {@code null}. Each setter takes what the run knew, or null for what it did not; {@link #uploaded} or
 * {@link #notUploaded} must be called before {@link #toJson}. The key is never written: of the target, only the
 * environment, the event and the commit are.
 */
public final class UploadDocument {

    public static final String SCHEMA = "https://witnyx.dev/schemas/upload/v1.json";

    private URI endpoint;
    private UploadTarget target;
    private UploadPayload payload;
    private boolean decided;
    private int exitCode;
    private UploadClient.Receipt receipt;
    private UploadFailure failure;
    private boolean failureRemembered;
    private int gapsSent;
    private Integer gapsPending;
    private List<String> notes = List.of();

    /** The URL the upload was sent to, or would have been; null when it was not decided. */
    public UploadDocument endpoint(URI endpoint) {
        this.endpoint = endpoint;
        return this;
    }

    /** The environment, event and commit, once the key, {@code --env} and {@code --event} passed; null before. */
    public UploadDocument target(UploadTarget target) {
        this.target = target;
        return this;
    }

    /** The SBOM and the report, once the SBOM was read; null before. */
    public UploadDocument payload(UploadPayload payload) {
        this.payload = payload;
        return this;
    }

    /**
     * The service recorded the upload, so the exit code is 0 (ruling 2). {@code receipt} is null when the service's
     * answer could not be read.
     */
    public UploadDocument uploaded(UploadClient.Receipt receipt) {
        this.decided = true;
        this.exitCode = 0;
        this.receipt = receipt;
        this.failure = null;
        return this;
    }

    /**
     * The service did not record the upload, for {@code failure}. {@code exitCode} is 0, or 2 with
     * {@code --require-upload}; {@code remembered} says whether the failure was written to the gap store.
     *
     * @throws IllegalArgumentException when {@code exitCode} is neither 0 nor 2
     */
    public UploadDocument notUploaded(UploadFailure failure, int exitCode, boolean remembered) {
        if (exitCode != 0 && exitCode != 2) {
            throw new IllegalArgumentException("exitCode is neither 0 nor 2: " + exitCode);
        }
        this.decided = true;
        this.failure = Objects.requireNonNull(failure, "failure");
        this.exitCode = exitCode;
        this.failureRemembered = remembered;
        this.receipt = null;
        return this;
    }

    /**
     * {@code sent}: the gaps the last request carried, 0 when none or when nothing was sent. {@code pending}: the gaps
     * still waiting after this run, or null when the gap store could not be read.
     *
     * @throws IllegalArgumentException when a count is negative
     */
    public UploadDocument gaps(int sent, Integer pending) {
        if (sent < 0 || (pending != null && pending < 0)) {
            throw new IllegalArgumentException("a count of gaps is negative");
        }
        this.gapsSent = sent;
        this.gapsPending = pending;
        return this;
    }

    /** The notes of the run, in order: fixed text with counts, paths and the service's codes. */
    public UploadDocument notes(List<String> notes) {
        this.notes = List.copyOf(notes);
        return this;
    }

    /**
     * The document, members in ruling 12's order.
     *
     * @throws IllegalStateException when neither {@link #uploaded} nor {@link #notUploaded} was called
     */
    public ObjectNode toJson() {
        if (!decided) {
            throw new IllegalStateException("the outcome is not set: call uploaded or notUploaded first");
        }
        ObjectNode root = JsonNodeFactory.instance.objectNode();
        root.put("schema", SCHEMA);
        root.put("status", failure == null ? "uploaded" : "not_uploaded");
        root.put("exitCode", exitCode);
        if (endpoint != null) {
            root.put("endpoint", endpoint.toString());
        }
        if (target != null) {
            root.put("environment", target.environment());
            root.put("event", target.event());
            if (target.commit() != null) {
                root.put("commit", target.commit());
                root.put("commitSource", target.commitSource());
            }
        }
        if (payload != null) {
            putFiles(root);
        }
        if (receipt != null) {
            ObjectNode node = root.putObject("receipt");
            node.put("deploy", receipt.deploy());
            node.put("service", receipt.service());
            node.put("receivedAt", receipt.receivedAt());
            node.put("evidenceSeq", receipt.evidenceSeq());
            node.put("evidenceHash", receipt.evidenceHash());
            node.put("gapsRecorded", receipt.gapsRecorded());
        }
        if (failure != null) {
            putFailure(root);
        }
        root.put("gapsSent", gapsSent);
        if (gapsPending != null) {
            root.put("gapsPending", gapsPending);
        }
        if (failure != null) {
            root.put("failureRemembered", failureRemembered);
        }
        ArrayNode array = root.putArray("notes");
        notes.forEach(array::add);
        return root;
    }

    /** {@code sbom}, then {@code report} when it was sent, or {@code reportLeftOut} when it was given but not sent. */
    private void putFiles(ObjectNode root) {
        ObjectNode sbom = root.putObject("sbom");
        sbom.put("path", payload.sbomPath());
        sbom.put("sha256", payload.sbomSha256());
        sbom.put("format", payload.sbomFormat());
        sbom.put("componentCount", payload.componentCount());
        if (payload.report() != null) {
            ObjectNode report = root.putObject("report");
            report.put("path", payload.reportPath());
            report.put("sha256", payload.reportSha256());
        }
        if (payload.reportLeftOut() != null) {
            // The reason is the whole sentence, which starts with the path again (controller's ruling on Task 2).
            ObjectNode leftOut = root.putObject("reportLeftOut");
            leftOut.put("path", payload.reportPath());
            leftOut.put("reason", payload.reportLeftOut());
        }
    }

    private void putFailure(ObjectNode root) {
        ObjectNode node = root.putObject("failure");
        node.put("reason", failure.reason().wire());
        node.put("code", failure.code().id());
        node.put("message", failure.message());
        if (failure.hint() != null) {
            node.put("hint", failure.hint());
        }
        node.put("retryable", failure.retryable());
        if (failure.httpStatus() != null) {
            node.put("httpStatus", failure.httpStatus().intValue());
        }
        if (failure.serviceCode() != null) {
            node.put("serviceCode", failure.serviceCode());
        }
        if (failure.serviceField() != null) {
            node.put("serviceField", failure.serviceField());
        }
    }
}
