package com.witnyx.core.diff;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.json.JsonOutput;

import java.util.List;
import java.util.Map;

/**
 * The diff document, schemas/diff-v1.json (Plan X1, decision 3). It is built as a Jackson tree, not from records,
 * so the native binary needs no reflection metadata for it. {@code new DiffJsonWriter()} writes plain UTF-8, for
 * files; {@link #ascii()} writes ASCII only, for standard output, as {@link JsonOutput#write} explains.
 */
public final class DiffJsonWriter {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    private final boolean ascii;

    /** Plain UTF-8. */
    public DiffJsonWriter() {
        this(false);
    }

    private DiffJsonWriter(boolean ascii) {
        this.ascii = ascii;
    }

    /** A writer whose output is ASCII only. */
    public static DiffJsonWriter ascii() {
        return new DiffJsonWriter(true);
    }

    /**
     * @param toolVersion the Witnyx version that compared the files
     * @throws com.witnyx.core.error.WitnyxException WX-INTERNAL when Jackson cannot write it
     */
    public String write(Diff diff, String toolVersion) {
        return JsonOutput.write(document(diff, toolVersion), ascii);
    }

    static ObjectNode document(Diff diff, String toolVersion) {
        ObjectNode root = NODES.objectNode();
        root.put("schema", Diff.SCHEMA);
        ObjectNode tool = root.putObject("tool");
        tool.put("name", "witnyx");
        tool.put("version", toolVersion);
        root.put("changed", diff.changed());
        root.set("old", side(diff.older()));
        root.set("new", side(diff.newer()));
        if (diff.components() != null) {
            root.set("components", components(diff.components()));
        }
        if (diff.findings() != null) {
            root.set("findings", findings(diff.findings()));
        }
        if (diff.quality() != null) {
            root.set("quality", quality(diff.quality()));
        }
        root.set("notes", strings(diff.notes()));
        return root;
    }

    private static ObjectNode side(DiffSide side) {
        ObjectNode node = NODES.objectNode();
        if (side.productName() != null || side.productVersion() != null) {
            ObjectNode product = node.putObject("product");
            putIfPresent(product, "name", side.productName());
            putIfPresent(product, "version", side.productVersion());
        }
        if (side.sbom() != null) {
            ObjectNode sbom = node.putObject("sbom");
            var s = side.sbom().sbom();
            sbom.put("path", side.sbom().path());
            sbom.put("format", s.format().id());
            putIfPresent(sbom, "specVersion", s.specVersion());
            sbom.put("sha256", s.sha256());
            sbom.put("componentCount", s.components().size());
        }
        if (side.report() != null) {
            ReportFile r = side.report();
            ObjectNode report = node.putObject("report");
            report.put("path", r.path());
            report.put("sha256", r.sha256());
            putIfPresent(report, "toolVersion", r.toolVersion());
            putIfPresent(report, "checkedAt", r.checkedAt());
            report.put("status", r.status());
            report.put("complete", r.complete());
        }
        return node;
    }

    private static ObjectNode components(SbomDiff c) {
        ObjectNode node = NODES.objectNode();
        ArrayNode added = node.putArray("added");
        c.added().forEach(e -> added.add(entry(e)));
        ArrayNode removed = node.putArray("removed");
        c.removed().forEach(e -> removed.add(entry(e)));
        ArrayNode updated = node.putArray("updated");
        for (SbomDiff.Update u : c.updated()) {
            ObjectNode item = updated.addObject();
            putIfPresent(item, "purl", u.purl());
            item.put("name", u.name());
            item.set("oldVersions", strings(u.oldVersions()));
            item.set("newVersions", strings(u.newVersions()));
        }
        ArrayNode licences = node.putArray("licenceChanges");
        for (SbomDiff.LicenceChange l : c.licenceChanges()) {
            ObjectNode item = licences.addObject();
            putIfPresent(item, "purl", l.purl());
            item.put("name", l.name());
            item.set("oldLicences", strings(l.oldLicences()));
            item.set("newLicences", strings(l.newLicences()));
        }
        return node;
    }

    private static ObjectNode entry(SbomDiff.Entry e) {
        ObjectNode item = NODES.objectNode();
        putIfPresent(item, "purl", e.purl());
        item.put("name", e.name());
        item.set("versions", strings(e.versions()));
        item.set("licences", strings(e.licences()));
        return item;
    }

    private static ObjectNode findings(FindingsDiff f) {
        ObjectNode node = NODES.objectNode();
        ArrayNode added = node.putArray("new");
        f.newFindings().forEach(n -> added.add(finding(n)));
        ArrayNode gone = node.putArray("gone");
        f.gone().forEach(g -> gone.add(finding(g)));
        ArrayNode changed = node.putArray("statusChanged");
        for (FindingsDiff.StatusChange c : f.statusChanged()) {
            ObjectNode item = changed.addObject();
            item.put("kind", c.newer().kind());
            item.put("id", c.newer().id());
            putIfPresent(item, "severity", c.newer().severity());
            component(item, c.newer());
            if (c.newer().malicious()) {
                item.put("malicious", true);
            }
            item.put("oldStatus", c.older().status());
            item.put("newStatus", c.newer().status());
        }
        ObjectNode vulnerabilities = node.putObject("vulnerabilities");
        counts(vulnerabilities, "old", f.oldVulnerabilities());
        counts(vulnerabilities, "new", f.newVulnerabilities());
        oldNew(node.putObject("notAffected"), f.oldNotAffected(), f.newNotAffected());
        oldNew(node.putObject("pendingReview"), f.oldPendingReview(), f.newPendingReview());
        return node;
    }

    private static ObjectNode finding(ReportFinding f) {
        ObjectNode item = NODES.objectNode();
        item.put("kind", f.kind());
        item.put("id", f.id());
        putIfPresent(item, "severity", f.severity());
        item.put("status", f.status());
        component(item, f);
        if (f.malicious()) {
            item.put("malicious", true);
        }
        return item;
    }

    private static void component(ObjectNode item, ReportFinding f) {
        if (f.purl() == null && f.name() == null && f.version() == null) {
            return;
        }
        ObjectNode component = item.putObject("component");
        putIfPresent(component, "purl", f.purl());
        putIfPresent(component, "name", f.name());
        putIfPresent(component, "version", f.version());
    }

    private static ObjectNode quality(QualityDiff q) {
        ObjectNode node = NODES.objectNode();
        node.put("basis", q.basis());
        node.set("old", qualitySide(q.older()));
        node.set("new", qualitySide(q.newer()));
        node.put("note", QualityResult.LEGAL_NOTE);
        return node;
    }

    private static ObjectNode qualitySide(QualityDiff.Side side) {
        ObjectNode node = NODES.objectNode();
        node.put("profile", side.profile());
        node.put("score", side.score());
        node.put("euMinimumPass", side.euMinimumPass());
        return node;
    }

    private static void counts(ObjectNode parent, String field, Map<String, Integer> counts) {
        if (counts != null) {
            ObjectNode node = parent.putObject(field);
            counts.forEach(node::put);
        }
    }

    private static void oldNew(ObjectNode node, int older, int newer) {
        node.put("old", older);
        node.put("new", newer);
    }

    private static ArrayNode strings(List<String> values) {
        ArrayNode array = NODES.arrayNode();
        values.forEach(array::add);
        return array;
    }

    private static void putIfPresent(ObjectNode node, String field, String value) {
        if (value != null) {
            node.put(field, value);
        }
    }
}
