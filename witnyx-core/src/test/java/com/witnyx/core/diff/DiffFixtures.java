package com.witnyx.core.diff;

import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.DataSourceStatus;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.ProductInfo;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Result;
import com.witnyx.core.report.SbomInfo;
import com.witnyx.core.report.Severity;
import com.witnyx.core.report.Summary;
import com.witnyx.core.report.ToolInfo;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.testing.TestFindings;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** SBOMs, reports and sides for the diff tests. */
final class DiffFixtures {

    static final String OLD_CHECKED_AT = "2026-11-02T10:00:00Z";
    static final String NEW_CHECKED_AT = "2026-12-04T09:00:00Z";

    private DiffFixtures() {
    }

    // --- SBOMs --------------------------------------------------------------------------------------------------

    /** A CycloneDX 1.6 SBOM of my-app at {@code productVersion} with the given components. */
    static String cdx(String productVersion, String... components) {
        return """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "timestamp": "2026-11-14T09:00:00Z",
                    "component": {"type": "application", "bom-ref": "app", "name": "my-app", "version": "%s"}
                  },
                  "components": [%s]
                }
                """.formatted(productVersion, String.join(",", components));
    }

    /** One CycloneDX component; {@code purl} may be null. */
    static String component(String name, String version, String purl, String... licences) {
        StringBuilder b = new StringBuilder("{\"type\": \"library\", \"name\": \"").append(name).append('"');
        if (version != null) {
            b.append(", \"version\": \"").append(version).append('"');
        }
        if (purl != null) {
            b.append(", \"purl\": \"").append(purl).append('"');
        }
        if (licences.length > 0) {
            b.append(", \"licenses\": [")
                    .append(Stream.of(licences).map(l -> "{\"license\": {\"id\": \"" + l + "\"}}")
                            .collect(Collectors.joining(", ")))
                    .append(']');
        }
        return b.append('}').toString();
    }

    /** The SBOM file {@code path} holding {@code json}, read as the diff reads it. */
    static SbomFile sbomFile(String path, String json) {
        return (SbomFile) DiffFile.read(json.getBytes(StandardCharsets.UTF_8), path);
    }

    // --- Reports ------------------------------------------------------------------------------------------------

    static Result pass() {
        return new Result("pass", true, List.of("exploited"), List.of(), 0);
    }

    static Result fail() {
        return new Result("fail", true, List.of("exploited"), List.of("exploited"), 1);
    }

    static Result incomplete() {
        return new Result("incomplete", false, List.of("exploited"), List.of(), 0);
    }

    /** A finding on the component named by {@code purl}, a package URL with a version, or none when null. */
    static Finding finding(String id, FindingKind kind, Severity severity, FindingStatus status, String purl) {
        ComponentRef component = null;
        if (purl != null) {
            Purl parsed = Purl.parse(purl);
            component = new ComponentRef(parsed.canonical(), parsed.displayName(), parsed.version());
        }
        return new Finding(id, kind, severity, status, component, Map.of(), Fix.investigate(),
                TestFindings.docsUrl(kind));
    }

    static Finding exploited(String id, String purl) {
        return finding(id, FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE, purl);
    }

    static Finding vulnerability(String id, Severity severity, String purl) {
        return finding(id, FindingKind.VULNERABILITY, severity, FindingStatus.ACTIVE, purl);
    }

    static Finding malicious(String id, String purl) {
        Finding f = finding(id, FindingKind.VULNERABILITY, Severity.CRITICAL, FindingStatus.ACTIVE, purl);
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("osvId", id);
        details.put(ReportFindings.MALICIOUS, true);
        return new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), details, f.fix(), f.docsUrl());
    }

    static Finding withStatus(Finding f, FindingStatus status) {
        return new Finding(f.id(), f.kind(), f.severity(), status, f.component(), f.details(), f.fix(),
                f.docsUrl());
    }

    /**
     * A report of my-app at {@code version}, its findings as {@link ReportFindings#forReport} keeps them, and the
     * counts made from all of them, as ReleaseCheck makes them.
     */
    static Report report(String version, String checkedAt, Result result, QualityResult quality,
                         List<Finding> findings) {
        List<Finding> all = new ArrayList<>(findings);
        all.sort(ReportFindings.ORDER);
        int notAffected = (int) all.stream().filter(f -> f.status() == FindingStatus.NOT_AFFECTED).count();
        int pending = (int) all.stream().filter(f -> f.status() == FindingStatus.PENDING_REVIEW).count();
        Summary summary = new Summary(0, 0, result.complete() ? ReportFindings.vulnerabilityCounts(all) : null,
                notAffected, pending);
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.2.0"), checkedAt, Caller.unknown(),
                new ProductInfo("my-app", version),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), 4, 0), result, summary, quality, null,
                ReportFindings.forReport(all),
                List.of(DataSourceStatus.required("osv", "ok", null, null),
                        DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null, List.of());
    }

    static String json(Report report) {
        return new JsonReportWriter().write(report);
    }

    /** The report file {@code path} holding {@code report}, read as the diff reads it. */
    static ReportFile reportFile(String path, Report report) {
        return (ReportFile) DiffFile.read(json(report).getBytes(StandardCharsets.UTF_8), path);
    }

    static ReportFile oldReport(List<Finding> findings) {
        return reportFile("old-report.json", report("2.4.0", OLD_CHECKED_AT, pass(), null, findings));
    }

    static ReportFile newReport(List<Finding> findings) {
        return reportFile("witnyx-report.json", report("2.4.1", NEW_CHECKED_AT, pass(), null, findings));
    }

    // --- Whole diffs for the writers ------------------------------------------------------------------------------

    static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

    /** A diff with every part: components, findings of each list, and quality from the two SBOMs. */
    static Diff fullDiff() {
        SbomFile oldSbom = sbomFile("release-2.4.0/bom.json", cdx("2.4.0",
                component("lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "MIT"),
                component("request", "2.88.2", "pkg:npm/request@2.88.2", "Apache-2.0"),
                component("licence-flip", "1.0.0", "pkg:npm/licence-flip@1.0.0", "MIT"),
                component("log4j-core", "2.14.1", LOG4J, "Apache-2.0"),
                component("vendored-lib", "1.0", null)));
        SbomFile newSbom = sbomFile("bom.json", cdx("2.4.1",
                component("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT"),
                component("left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0", "MIT", "WTFPL"),
                component("licence-flip", "1.0.0", "pkg:npm/licence-flip@1.0.0", "GPL-3.0-only"),
                component("log4j-core", "2.14.1", LOG4J, "Apache-2.0"),
                component("vendored-lib", "1.1", null),
                component("flatmap-stream", "0.1.1", "pkg:npm/flatmap-stream@0.1.1", "MIT")));
        Finding cve45046 = exploited("CVE-2021-45046", LOG4J);
        ReportFile oldReport = reportFile("release-2.4.0/witnyx-report.json", report("2.4.0", OLD_CHECKED_AT,
                pass(), null, List.of(cve45046,
                        finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM,
                                FindingStatus.ACTIVE, null),
                        vulnerability("CVE-2020-8203", Severity.HIGH, "pkg:npm/lodash@4.17.20"))));
        ReportFile newReport = reportFile("witnyx-report.json", report("2.4.1", NEW_CHECKED_AT, fail(), null,
                List.of(withStatus(cve45046, FindingStatus.NOT_AFFECTED), exploited("CVE-2021-44228", LOG4J),
                        malicious("MAL-2025-20690", "pkg:npm/flatmap-stream@0.1.1"),
                        vulnerability("GHSA-xxxx-yyyy-zzzz", Severity.MEDIUM, "pkg:npm/left-pad@1.3.0"))));
        return Diff.compare(new DiffSide(oldSbom, oldReport), new DiffSide(newSbom, newReport));
    }

    /** Two reports, the old one incomplete, without quality: notes and unknown counts. */
    static Diff reportsOnlyDiff() {
        ReportFile older = reportFile("old.json", report("2.4.0", OLD_CHECKED_AT, incomplete(), null, List.of()));
        ReportFile newer = reportFile("new.json", report("2.4.1", NEW_CHECKED_AT, pass(), null,
                List.of(finding("eol:spring-framework@5.3", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                        "pkg:maven/org.springframework/spring-core@5.3.39"))));
        return Diff.compare(new DiffSide(null, older), new DiffSide(null, newer));
    }

    /** The same SBOM and report on both sides. */
    static Diff unchangedDiff() {
        SbomFile sbom = sbomFile("bom.json", cdx("2.4.1",
                component("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT")));
        ReportFile report = reportFile("witnyx-report.json", report("2.4.1", NEW_CHECKED_AT, pass(), null,
                List.of()));
        return Diff.compare(new DiffSide(sbom, report), new DiffSide(sbom, report));
    }

    /** Every string from the files tries to break out of the terminal, the Markdown table or a comment. */
    static Diff hostileDiff() {
        String esc = "\\" + "u001b";
        String name = "evil" + esc + "[2K| `tick` <!-- hidden --> @someone";
        SbomFile older = sbomFile("old.json", cdx("1.0", component("plain", "1", "pkg:npm/plain@1")));
        SbomFile newer = sbomFile("new" + (char) 0x1B + "[31m.json", cdx("2.0" + esc + "[2K",
                component("plain", "1", "pkg:npm/plain@1"),
                component(name, "1|2", null, "MIT|GPL")));
        return Diff.compare(new DiffSide(older, null), new DiffSide(newer, null));
    }
}
