package com.witnyx.core.testing;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.report.Caller;
import java.util.Locale;
import java.util.ArrayList;
import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.DataSourceStatus;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.ProductInfo;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Result;
import com.witnyx.core.report.SbomInfo;
import com.witnyx.core.report.Severity;
import com.witnyx.core.report.Summary;
import com.witnyx.core.report.SupportPeriod;
import com.witnyx.core.report.ToolInfo;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Ready-made reports for writer tests. */
public final class SampleReports {

    private SampleReports() {
    }

    public static Report failing() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("osvId", "GHSA-jfh8-c2jp-5v3q");
        details.put("kevDateAdded", "2021-12-10");
        details.put("knownRansomwareUse", true);
        details.put("awareAt", "2026-11-14T09:12:03Z");
        Finding finding = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE,
                new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "org.apache.logging.log4j:log4j-core", "2.14.1"),
                details, new Fix("upgrade", "2.15.0", List.of()), "https://docs.witnyx.dev/findings/exploited");
        return report(new Result("fail", true, List.of("exploited"), List.of("exploited"), 1), 1, List.of(finding),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)"),
                RegulatoryNote.standard());
    }

    public static Report pendingReview() {
        Finding finding = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
                FindingStatus.PENDING_REVIEW,
                new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "org.apache.logging.log4j:log4j-core", "2.14.1"),
                Map.of(), Fix.investigate(), "https://docs.witnyx.dev/findings/exploited");
        return report(new Result("fail", true, List.of("exploited"), List.of("exploited"), 1), 1, List.of(finding),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), RegulatoryNote.standard());
    }

    public static Report passing() {
        return report(new Result("pass", true, List.of("exploited"), List.of(), 0), 1, List.of(),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null);
    }

    public static Report incomplete() {
        return report(new Result("incomplete", false, List.of("exploited"), List.of(), 0), 3, List.of(),
                List.of(DataSourceStatus.required("osv", "error", null, "HTTP 503 from api.osv.dev"),
                        DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null);
    }

    /** Incomplete because OSV is down; ENISA is down too, which never makes a run incomplete. */
    public static Report incompleteWithEnisaDown() {
        return report(new Result("incomplete", false, List.of("exploited"), List.of(), 0), 3, List.of(),
                List.of(DataSourceStatus.required("osv", "error", null, "HTTP 503 from api.osv.dev"),
                        DataSourceStatus.required("cisa-kev", "ok", null, null),
                        DataSourceStatus.optional("enisa-euvd", "error", null,
                                "HTTP 503 from euvdservices.enisa.europa.eu; exploited findings are shown without the ENISA tag")),
                List.of(), null);
    }

    public static Report incompleteWithoutMessage() {
        return report(new Result("incomplete", false, List.of("exploited"), List.of(), 0), 3, List.of(),
                List.of(DataSourceStatus.required("osv", "skipped", null, null),
                        DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null);
    }

    /** A failing, incomplete report where every outside string tries to inject into a terminal or CI log. */
    public static Report hostile() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kevDateAdded", "2021-12-10\u001b[2K");
        Finding finding = new Finding("\u00a0::add-mask::CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
                FindingStatus.ACTIVE,
                new ComponentRef("pkg:maven/evil/evil@1.0",
                        "evil\n[PASS] No actively exploited vulnerabilities found\n::error::forged", "1.0\r\u009b2K"),
                details, new Fix("upgrade", "2.0 ##vso[task.setvariable variable=x]1", List.of()),
                "https://docs.witnyx.dev/findings/exploited");
        return report(new Result("fail", false, List.of("exploited"), List.of("exploited"), 1), 1, List.of(finding),
                List.of(DataSourceStatus.required("osv", "error", null, "HTTP 500\n::warning::forged \u202eboom"),
                        DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), RegulatoryNote.standard(), new ProductInfo("app\u001b]0;title\u0007", "1\n::error::x"));
    }

    /**
     * A passing report whose SBOM has these components without a package URL with a version, and two more
     * components that were checked.
     */
    public static Report passingWithout(List<ComponentRef> withoutPackageUrl) {
        List<DataSourceStatus> sources = List.of(DataSourceStatus.required("osv", "ok", null, null),
                DataSourceStatus.required("cisa-kev", "ok", null, null));
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.1.0-test"), "2026-11-14T09:12:03Z",
                Caller.unknown(), new ProductInfo("my-app", "2.4.1"),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), withoutPackageUrl.size() + 2,
                        withoutPackageUrl.size(), withoutPackageUrl),
                new Result("pass", true, List.of("exploited"), List.of(), 0), summary(List.of(), sources), List.of(),
                sources, List.of(), null, List.of());
    }

    private static Report report(Result result, int notChecked, List<Finding> findings, List<DataSourceStatus> sources,
                                 List<String> nextActions, RegulatoryNote note) {
        return report(result, notChecked, findings, sources, nextActions, note, new ProductInfo("my-app", "2.4.1"));
    }

    /**
     * Each sample SBOM has three components; nested-lib has no package URL, as in cyclonedx-1.6-minimal.json. The
     * repository folder is the default, ".", as in a run of witnyx check (issue #8).
     */
    private static Report report(Result result, int notChecked, List<Finding> findings, List<DataSourceStatus> sources,
                                 List<String> nextActions, RegulatoryNote note, ProductInfo product) {
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.1.0-test"), "2026-11-14T09:12:03Z",
                Caller.unknown(), product,
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), 3, notChecked,
                        List.of(new ComponentRef(null, "nested-lib", "1.0.0"))),
                result, summary(findings, sources), null, null, findings, sources, nextActions, note, List.of(), null,
                ".", Map.of());
    }

    /**
     * The summary for these findings and sources, counted as ReleaseCheck counts them. A count whose check did not
     * run is left out (Plan 3A ruling 3): no OSV answer means no exploited or vulnerability count, no CISA KEV data
     * no exploited count, and no end-of-life data no end-of-life count. {@code exploited} counts the unresolved
     * exploited findings (active or pending review); {@code notAffected} and {@code pendingReview} count the
     * findings with that status. The vulnerability map is the five-key
     * count of the findings, as ReleaseCheck writes it.
     */
    private static Summary summary(List<Finding> findings, List<DataSourceStatus> sources) {
        boolean osv = answered(sources, "osv");
        boolean kev = answered(sources, "cisa-kev");
        boolean eol = answered(sources, "endoflife-date");
        int exploited = ReportFindings.unresolved(findings, FindingKind.EXPLOITED).size();
        int pastEndOfLife = (int) ReportFindings.unresolved(findings, FindingKind.EOL).stream()
                .filter(ReportFindings::isPastEndOfLife).count();
        return new Summary(osv && kev ? exploited : null, eol ? pastEndOfLife : null,
                osv ? ReportFindings.vulnerabilityCounts(findings) : null,
                ReportFindings.withStatus(findings, FindingStatus.NOT_AFFECTED).size(),
                ReportFindings.withStatus(findings, FindingStatus.PENDING_REVIEW).size());
    }

    private static boolean answered(List<DataSourceStatus> sources, String name) {
        return sources.stream().anyMatch(s -> s.name().equals(name)
                && (s.status().equals("ok") || s.status().equals("cached")));
    }

    /** One exploited finding approved as not affected, and one vulnerability awaiting a person's approval. */
    public static Report assessed() {
        Map<String, Object> approved = new LinkedHashMap<>();
        approved.put("justification", "vulnerable_code_not_in_execute_path");
        approved.put("assessedBy", "claude-code (agent)");
        approved.put("approvedBy", "Jane Doe <jane@example.com>");
        approved.put("approvedOn", "2026-11-01");
        approved.put("expires", "2027-05-01");
        Finding notAffected = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
                FindingStatus.NOT_AFFECTED,
                new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "org.apache.logging.log4j:log4j-core", "2.14.1"),
                Map.of("assessment", approved), Fix.investigate(),
                "https://docs.witnyx.dev/findings/exploited");
        Map<String, Object> proposed = new LinkedHashMap<>();
        proposed.put("justification", "component_not_present");
        proposed.put("assessedBy", "claude-code (agent)");
        proposed.put("expires", "2027-05-01");
        Finding pending = new Finding("CVE-2020-8203", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.PENDING_REVIEW, new ComponentRef("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"),
                Map.of("assessment", proposed), new Fix("upgrade", "4.17.21", List.of()),
                "https://docs.witnyx.dev/findings/vulnerability");
        return report(new Result("pass", true, List.of("exploited"), List.of(), 0), 1, List.of(notAffected, pending),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null);
    }

    /**
     * One active and one pending vulnerability. The summary counts both, but only the active one belongs in the
     * vulnerability list; the pending one is listed under "Pending human review" and is never cut.
     */
    public static Report withActiveAndPendingVulnerability() {
        Finding active = new Finding("CVE-2099-0001", FindingKind.VULNERABILITY, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"), Map.of("osvId", "GHSA-CVE-2099-0001"),
                new Fix("upgrade", "4.17.21", List.of()), "https://docs.witnyx.dev/findings/vulnerability");
        Map<String, Object> proposed = new LinkedHashMap<>();
        proposed.put("justification", "component_not_present");
        proposed.put("assessedBy", "claude-code (agent)");
        proposed.put("expires", "2027-05-01");
        Finding pending = new Finding("CVE-2020-8203", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.PENDING_REVIEW, new ComponentRef("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"),
                Map.of("assessment", proposed), new Fix("upgrade", "4.17.21", List.of()),
                "https://docs.witnyx.dev/findings/vulnerability");
        Map<String, Integer> counts = new LinkedHashMap<>();
        counts.put("critical", 0);
        counts.put("high", 2);
        counts.put("medium", 0);
        counts.put("low", 0);
        counts.put("unknown", 0);
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.1.0-test"), "2026-11-14T09:12:03Z",
                Caller.unknown(), new ProductInfo("my-app", "2.4.1"),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), 3, 0),
                new Result("pass", true, List.of("exploited"), List.of(), 0), new Summary(0, null, counts, 0, 1),
                List.of(active, pending),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null, List.of());
    }

    /** An exploited finding whose "not affected" assessment ran out the day before. */
    public static Report expiredAssessment() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kevDateAdded", "2021-12-10");
        details.put("assessmentExpired", "2026-11-13");
        Finding finding = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE,
                new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "org.apache.logging.log4j:log4j-core", "2.14.1"),
                details, new Fix("upgrade", "2.15.0", List.of()), "https://docs.witnyx.dev/findings/exploited");
        return report(new Result("fail", true, List.of("exploited"), List.of("exploited"), 1), 1, List.of(finding),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), RegulatoryNote.standard());
    }

    /** An approved assessment whose approver text tries to inject into the terminal. */
    public static Report hostileAssessment() {
        Map<String, Object> approved = new LinkedHashMap<>();
        approved.put("justification", "component_not_present\n::error::forged");
        approved.put("approvedBy", "Jane\u001b[2K <jane@example.com>");
        approved.put("approvedOn", "2026-11-01");
        approved.put("expires", "2027-05-01\u202e");
        Finding notAffected = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
                FindingStatus.NOT_AFFECTED, new ComponentRef("pkg:maven/evil/evil@1.0", "evil", "1.0"),
                Map.of("assessment", approved), Fix.investigate(),
                "https://docs.witnyx.dev/findings/exploited");
        return report(new Result("pass", true, List.of("exploited"), List.of(), 0), 1, List.of(notAffected),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null);
    }

    public static Report staleKev() {
        return report(new Result("pass", true, List.of("exploited"), List.of(), 0), 1, List.of(),
                List.of(DataSourceStatus.required("osv", "ok", null, null),
                        DataSourceStatus.required("cisa-kev", "cached", 72L,
                                "download failed (HTTP 503 from www.cisa.gov); using the cached copy")),
                List.of(), null);
    }

    /** A known malicious package (OpenSSF's MAL- record in OSV), which fails the exploited rule (Plan N1). */
    public static Finding maliciousFinding() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("osvId", "MAL-2025-20690");
        details.put("malicious", true);
        return new Finding("MAL-2025-20690", FindingKind.VULNERABILITY, Severity.CRITICAL, FindingStatus.ACTIVE,
                new ComponentRef("pkg:npm/flatmap-stream@0.1.1", "flatmap-stream", "0.1.1"), details,
                Fix.investigate(), "https://docs.witnyx.dev/findings/vulnerability");
    }

    public static Report malicious() {
        return report(new Result("fail", true, List.of("exploited"), List.of("exploited"), 1), 0,
                List.of(maliciousFinding()),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of("Remove flatmap-stream 0.1.1, a known malicious package (MAL-2025-20690), and check the machines "
                        + "that installed it"),
                null);
    }

    public static Report withVulnerabilities() {
        return vulnerabilityReport(new Result("pass", true, List.of("exploited"), List.of(), 0));
    }

    public static Report failedOnCritical() {
        return vulnerabilityReport(new Result("fail", true, List.of("critical"), List.of("critical"), 1));
    }

    static Report vulnerabilityReport(Result result) {
        List<Finding> findings = new ArrayList<>();
        String[][] rows = {
                {"CVE-2099-0001", "critical", "4.17.21"},
                {"CVE-2099-0002", "high", "4.17.21"},
                {"CVE-2099-0003", "high", null},
                {"CVE-2099-0004", "medium", "4.17.21"},
                {"CVE-2099-0005", "medium", "4.17.21"}};
        for (String[] row : rows) {
            findings.add(new Finding(row[0], FindingKind.VULNERABILITY,
                    Severity.valueOf(row[1].toUpperCase(Locale.ROOT)), FindingStatus.ACTIVE,
                    new ComponentRef("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"), Map.of("osvId", "GHSA-" + row[0]),
                    row[2] == null ? Fix.investigate() : new Fix("upgrade", row[2], List.of()),
                    "https://docs.witnyx.dev/findings/vulnerability"));
        }
        Map<String, Integer> counts = new LinkedHashMap<>();
        counts.put("critical", 1);
        counts.put("high", 2);
        counts.put("medium", 3);
        counts.put("low", 0);
        counts.put("unknown", 1);
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.1.0-test"), "2026-11-14T09:12:03Z",
                Caller.unknown(), new ProductInfo("my-app", "2.4.1"),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), 3, 0),
                result, new Summary(0, null, counts, 0, 0), findings,
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null, List.of());
    }

    public static Report failingWithEnisa() {
        Report base = failing();
        Finding f = base.findings().getFirst();
        Map<String, Object> details = new LinkedHashMap<>(f.details());
        details.put("euvdId", "EUVD-2021-34768");
        Finding tagged = new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), details, f.fix(),
                f.docsUrl());
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                base.result(), base.summary(), List.of(tagged), base.dataSources(), base.nextActions(),
                base.regulatoryNote(), base.agentNotes());
    }

    public static Report enisaDown() {
        return report(new Result("pass", true, List.of("exploited"), List.of(), 0), 1, List.of(),
                List.of(DataSourceStatus.required("osv", "ok", null, null),
                        DataSourceStatus.required("cisa-kev", "ok", null, null),
                        DataSourceStatus.optional("enisa-euvd", "error", null,
                                "HTTP 503 from euvdservices.enisa.europa.eu; exploited findings are shown without the ENISA tag")),
                List.of(), null);
    }

    public static Report withEndOfLife() {
        Map<String, Object> past = new LinkedHashMap<>();
        past.put("product", "Spring Framework");
        past.put("productId", "spring-framework");
        past.put("cycle", "6.0");
        past.put("eolFrom", "2024-06-30");
        past.put("oldestSupported", "7.0");
        Map<String, Object> soon = new LinkedHashMap<>();
        soon.put("product", "Example Framework");
        soon.put("productId", "example-framework");
        soon.put("cycle", "3");
        soon.put("eolFrom", "2027-01-31");
        List<Finding> findings = List.of(
                new Finding("eol:spring-framework@6.0", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                        new ComponentRef("pkg:maven/org.springframework/spring-core@6.0.23",
                                "org.springframework:spring-core", "6.0.23"),
                        past, new Fix("upgrade", "7.0.10", List.of()), "https://docs.witnyx.dev/findings/eol"),
                new Finding("eol:example-framework@3", FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE,
                        new ComponentRef("pkg:maven/com.example/example-core@3.2.1", "com.example:example-core", "3.2.1"),
                        soon, Fix.investigate(), "https://docs.witnyx.dev/findings/eol"));
        return report(new Result("fail", true, List.of("eol"), List.of("eol"), 1), 0, findings,
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null),
                        DataSourceStatus.optional("endoflife-date", "ok", null, null)),
                List.of(), null);
    }

    /**
     * A support period declared to 2031-12 (Plan X6), checked on 2026-11-14: Spring Framework 6.0 is past its end and
     * Example Framework 3 ends within 90 days, both before 2031-12, so both carry the marker; Jackson 2.19 and
     * Hibernate ORM 6.6 end after the 90 days but before 2031-12, so they are there only because of the period. 14 of
     * 212 components were compared, and the four end before it.
     */
    public static Report withSupportPeriod() {
        String until = "2031-12";
        Map<String, Object> soon = eolDetails("Example Framework", "example-framework", "3", "2027-01-31");
        soon.put(ReportFindings.BEFORE_SUPPORT_PERIOD_END, until);
        List<Finding> findings = new ArrayList<>(List.of(
                marked(pastEndOfLife("Spring Framework", "spring-framework", "6.0", "2024-06-30", "7.0.10",
                        "pkg:maven/org.springframework/spring-core@6.0.23", "org.springframework:spring-core",
                        "6.0.23"), until),
                new Finding("eol:example-framework@3", FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE,
                        new ComponentRef("pkg:maven/com.example/example-core@3.2.1", "com.example:example-core",
                                "3.2.1"),
                        soon, Fix.investigate(), "https://docs.witnyx.dev/findings/eol"),
                beforeSupportEnd("Jackson", "jackson-databind", "2.19", "2029-06-30", until,
                        "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.19.1",
                        "com.fasterxml.jackson.core:jackson-databind", "2.19.1"),
                beforeSupportEnd("Hibernate ORM", "hibernate-orm", "6.6", "2030-04-30", until,
                        "pkg:maven/org.hibernate.orm/hibernate-core@6.6.4", "org.hibernate.orm:hibernate-core",
                        "6.6.4")));
        findings.sort(ReportFindings.ORDER);
        return supportReport(new Result(Result.FAIL, true, List.of("eol"), List.of("eol"), 1), findings, 212,
                endOfLifeSources("ok"), List.of(), new SupportPeriod(until, 14, 4));
    }

    /** A support period declared to 2031-12, and no compared component ends before it: 2 of 3 compared. */
    public static Report withSupportPeriodNoneFound() {
        return supportReport(new Result(Result.PASS, true, List.of("exploited"), List.of(), 0), List.of(), 3,
                endOfLifeSources("ok"), List.of(), new SupportPeriod("2031-12", 2, 0));
    }

    /** A support period declared to 2031-12, and endoflife.date did not answer: nothing was compared. */
    public static Report withSupportPeriodNotCompared() {
        return supportReport(new Result(Result.PASS, true, List.of("exploited"), List.of(), 0), List.of(), 3,
                endOfLifeSources("error"), List.of(), SupportPeriod.notCompared("2031-12"));
    }

    /**
     * A support period declared to 2025-06, which has passed by the check on 2026-11-14: Spring Framework 6.0 ended
     * before it, and is listed in the past-end-of-life block only; the report says the date has passed and adds the
     * next step ReleaseCheck adds.
     */
    public static Report withEndedSupportPeriod() {
        String until = "2025-06";
        List<Finding> findings = List.of(marked(pastEndOfLife("Spring Framework", "spring-framework", "6.0",
                "2024-06-30", "7.0.10", "pkg:maven/org.springframework/spring-core@6.0.23",
                "org.springframework:spring-core", "6.0.23"), until));
        return supportReport(new Result(Result.PASS, true, List.of("exploited"), List.of(), 0), findings, 3,
                endOfLifeSources("ok"),
                List.of("Check the end of the support period, 2025-06 (--support-until or product.supportUntil in "
                        + ".witnyx.yml): that date has passed"),
                new SupportPeriod(until, 1, 1));
    }

    private static Report supportReport(Result result, List<Finding> findings, int components,
                                        List<DataSourceStatus> sources, List<String> nextActions,
                                        SupportPeriod period) {
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.1.0-test"), "2026-11-14T09:12:03Z",
                Caller.unknown(), new ProductInfo("my-app", "2.4.1"),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), components, 0, List.of()),
                result, summary(findings, sources), null, null, findings, sources, nextActions, null, List.of(),
                period);
    }

    private static List<DataSourceStatus> endOfLifeSources(String endOfLife) {
        return List.of(DataSourceStatus.required("osv", "ok", null, null),
                DataSourceStatus.required("cisa-kev", "ok", null, null),
                DataSourceStatus.optional("endoflife-date", endOfLife, null,
                        endOfLife.equals("ok") ? null : "endoflife.date did not answer"));
    }

    private static Map<String, Object> eolDetails(String product, String productId, String cycle, String eolFrom) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("product", product);
        details.put("productId", productId);
        details.put("cycle", cycle);
        details.put("eolFrom", eolFrom);
        return details;
    }

    /** {@code f} with the support-period marker added after its other details, as EolCheck orders them. */
    private static Finding marked(Finding f, String until) {
        Map<String, Object> details = new LinkedHashMap<>(f.details());
        details.put(ReportFindings.BEFORE_SUPPORT_PERIOD_END, until);
        return new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), details, f.fix(), f.docsUrl());
    }

    /** An {@code info} end-of-life finding there only because its cycle ends before the support period. */
    private static Finding beforeSupportEnd(String product, String productId, String cycle, String eolFrom,
                                            String until, String purl, String name, String version) {
        Map<String, Object> details = eolDetails(product, productId, cycle, eolFrom);
        details.put(ReportFindings.BEFORE_SUPPORT_PERIOD_END, until);
        return new Finding("eol:" + productId + "@" + cycle, FindingKind.EOL, Severity.INFO, FindingStatus.ACTIVE,
                new ComponentRef(purl, name, version), details, Fix.investigate(),
                "https://docs.witnyx.dev/findings/eol");
    }

    public static Report withUndatedEndOfLife() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("product", "Legacy Framework");
        details.put("productId", "legacy-framework");
        details.put("cycle", "1");
        List<Finding> findings = List.of(new Finding("eol:legacy-framework@1", FindingKind.EOL, Severity.HIGH,
                FindingStatus.ACTIVE,
                new ComponentRef("pkg:maven/com.example/legacy-core@1.9", "com.example:legacy-core", "1.9"),
                details, Fix.investigate(), "https://docs.witnyx.dev/findings/eol"));
        return report(new Result("pass", true, List.of("exploited"), List.of(), 0), 0, findings,
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null),
                        DataSourceStatus.optional("endoflife-date", "ok", null, null)),
                List.of(), null);
    }

    /** A passing report that carries an SBOM quality result. */
    public static Report withQuality(QualityResult quality) {
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", "0.1.0-test"), "2026-11-14T09:12:03Z",
                Caller.unknown(), new ProductInfo("my-app", "2.4.1"),
                new SbomInfo("bom.json", "cyclonedx", "1.6", "ab".repeat(32), 4, 1),
                new Result("pass", true, List.of("exploited"), List.of(), 0), new Summary(0, null, ReportFindings.vulnerabilityCounts(List.of()), 0, 0),
                quality, List.of(),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), null, List.of());
    }

    /** A report that only a quality rule failed, such as {@code rule} "quality:80". */
    public static Report failedOnQuality(QualityResult quality, String rule) {
        Report base = withQuality(quality);
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                new Result("fail", true, List.of(rule), List.of(rule), 1), base.summary(), quality, null,
                base.findings(), base.dataSources(), base.nextActions(), base.regulatoryNote(), base.agentNotes());
    }

    /** The quality of cyclonedx-1.6-minimal.json, cut down to the fields the text report prints. */
    public static QualityResult minimalQuality() {
        return new QualityResult(true, null, "bsi-tr-03183-2@2.1.0", 21, 9, 42,
                List.of(new FieldCoverage("sbom-creator", "SBOM creator", "required", 0, 1),
                        new FieldCoverage("timestamp", "Timestamp", "required", 1, 1),
                        new FieldCoverage("component-creator", "Component creator", "required", 0, 4),
                        new FieldCoverage("filename", "Filename", "required", 0, 4),
                        new FieldCoverage("dependencies", "Dependencies", "required", 0, 4)),
                List.of("component-creator", "filename", "dependencies"), false, false,
                List.of("2 components have licences without acknowledgement; BSI TR-03183-2 counts only licences "
                        + "marked \"concluded\" (distribution licences) or \"declared\" (original licences)."));
    }

    /** An SBOM that fails the EU legal minimum, is below the BSI baseline and carries vulnerability data. */
    public static QualityResult failingQuality() {
        return new QualityResult(false, "Cannot confirm top-level dependencies: the SBOM does not name its product "
                + "(CycloneDX metadata.component, SPDX described package).", "bsi-tr-03183-2@2.1.0", 50, 1, 2,
                List.of(new FieldCoverage("sbom-creator", "SBOM creator", "required", 1, 1),
                        new FieldCoverage("timestamp", "Timestamp", "required", 0, 1)),
                List.of(), true, true, List.of());
    }

    private static final String DISCLOSURE_DOCS = "https://docs.witnyx.dev/findings/disclosure";

    /** The failing report, plus no SECURITY.md and a security.txt that expires within 30 days. */
    public static Report withDisclosureGaps() {
        Finding md = new Finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of("status", "missing"),
                new Fix("add-file", null, List.of("SECURITY.md")), DISCLOSURE_DOCS);
        Finding txt = new Finding("disclosure:security-txt", FindingKind.DISCLOSURE, Severity.INFO,
                FindingStatus.ACTIVE, null,
                Map.of("status", "expiring", "source", ".well-known/security.txt", "expires", "2026-12-01T00:00:00Z"),
                new Fix("edit-file", null, List.of(".well-known/security.txt")), DISCLOSURE_DOCS);
        return withDisclosure(failing(), new DisclosureResult("missing", null, "expiring", ".well-known/security.txt",
                "2026-12-01T00:00:00Z"), List.of(md, txt));
    }

    public static Report withDisclosureFound() {
        return withDisclosure(passing(), new DisclosureResult("found", ".github/SECURITY.md", "valid",
                "https://example.com/.well-known/security.txt", "2027-05-20T00:00:00Z"), List.of());
    }

    public static Report withInvalidSecurityTxt() {
        Finding txt = new Finding("disclosure:security-txt", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null,
                Map.of("status", "invalid", "source", ".well-known/security.txt",
                        "problems", List.of("no Contact field", "no Expires field")),
                new Fix("edit-file", null, List.of(".well-known/security.txt")), DISCLOSURE_DOCS);
        return withDisclosure(passing(), new DisclosureResult("found", "SECURITY.md", "invalid",
                ".well-known/security.txt", null), List.of(txt));
    }

    /** File paths and URLs that try to inject into a terminal or CI log. */
    public static Report withHostileDisclosure() {
        Finding md = new Finding("disclosure:security-md", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of("status", "no-contact", "path", "docs/SECURITY.md\u001b[2K"),
                new Fix("edit-file", null, List.of("docs/SECURITY.md\u001b[2K")), DISCLOSURE_DOCS);
        return withDisclosure(passing(), new DisclosureResult("no-contact", "docs/SECURITY.md\u001b[2K", "unreachable",
                "https://example.com/\n::error::forged\u202e", null), List.of(md));
    }

    private static Report withDisclosure(Report base, DisclosureResult disclosure, List<Finding> extra) {
        List<Finding> findings = new ArrayList<>(base.findings());
        findings.addAll(extra);
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                base.result(), base.summary(), base.quality(), disclosure, findings, base.dataSources(),
                base.nextActions(), base.regulatoryNote(), base.agentNotes());
    }

    /** A pending finding whose approval is dated in the future. */
    public static Report futureApproval() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("assessment", Map.of("justification", "component_not_present", "expires", "2030-12-31"));
        details.put("assessmentProblem", "approvedOn 2030-01-01 is in the future");
        Finding finding = new Finding("CVE-2021-44228", FindingKind.EXPLOITED, Severity.CRITICAL,
                FindingStatus.PENDING_REVIEW,
                new ComponentRef("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "org.apache.logging.log4j:log4j-core", "2.14.1"),
                details, Fix.investigate(), "https://docs.witnyx.dev/findings/exploited");
        return report(new Result("fail", true, List.of("exploited"), List.of("exploited"), 1), 1, List.of(finding),
                List.of(DataSourceStatus.required("osv", "ok", null, null), DataSourceStatus.required("cisa-kev", "ok", null, null)),
                List.of(), RegulatoryNote.standard());
    }

    /** {@code base} with another result, for headline tests. */
    public static Report withResult(Report base, Result result) {
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                result, base.summary(), base.quality(), base.disclosure(), base.findings(), base.dataSources(),
                base.nextActions(), base.regulatoryNote(), base.agentNotes(), base.supportPeriod(), base.repoDir(),
                base.nextActionsByFinding());
    }

    /** {@code base} with another repository folder, or none (issue #8). */
    public static Report withRepoDir(Report base, String repoDir) {
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                base.result(), base.summary(), base.quality(), base.disclosure(), base.findings(), base.dataSources(),
                base.nextActions(), base.regulatoryNote(), base.agentNotes(), base.supportPeriod(), repoDir,
                base.nextActionsByFinding());
    }

    /** {@code base} with other findings; the summary and next actions stay as they were. */
    public static Report withFindings(Report base, List<Finding> findings) {
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                base.result(), base.summary(), base.quality(), base.disclosure(), findings, base.dataSources(),
                base.nextActions(), base.regulatoryNote(), base.agentNotes(), base.supportPeriod(), base.repoDir(),
                base.nextActionsByFinding());
    }

    /**
     * Five Spring Framework 6.0 artifacts and one Spring Boot 3.1 artifact past end of life; no rule failed. The
     * findings are in ReportFindings.ORDER, as ReleaseCheck sorts them: the IDs put Spring Boot first, and the
     * package URLs order the Spring Framework artifacts (aop, beans, context, core, web).
     */
    public static Report withGroupedEndOfLife() {
        List<Finding> findings = new ArrayList<>();
        for (String artifact : List.of("spring-core", "spring-beans", "spring-context", "spring-web", "spring-aop")) {
            findings.add(pastEndOfLife("Spring Framework", "spring-framework", "6.0", "2024-06-30", "7.0.10",
                    "pkg:maven/org.springframework/" + artifact + "@6.0.23", "org.springframework:" + artifact,
                    "6.0.23"));
        }
        findings.add(pastEndOfLife("Spring Boot", "spring-boot", "3.1", "2024-05-18", "3.5.7",
                "pkg:maven/org.springframework.boot/spring-boot@3.1.12", "org.springframework.boot:spring-boot",
                "3.1.12"));
        findings.sort(ReportFindings.ORDER);
        return report(new Result(Result.PASS, true, List.of("exploited"), List.of(), 0), 0, findings,
                List.of(DataSourceStatus.required("osv", "ok", null, null),
                        DataSourceStatus.required("cisa-kev", "ok", null, null),
                        DataSourceStatus.optional("endoflife-date", "ok", null, null)),
                List.of(), null);
    }

    private static Finding pastEndOfLife(String product, String productId, String cycle, String eolFrom, String to,
                                         String purl, String name, String version) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("product", product);
        details.put("productId", productId);
        details.put("cycle", cycle);
        details.put("eolFrom", eolFrom);
        return new Finding("eol:" + productId + "@" + cycle, FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef(purl, name, version), details, new Fix("upgrade", to, List.of()),
                "https://docs.witnyx.dev/findings/eol");
    }

    /**
     * Every sample report by name: each public no-argument method of this class that returns a {@link Report},
     * plus the quality samples. Writer and schema tests run over all of them, so a new sample is covered as soon
     * as it is added.
     */
    public static Map<String, Report> all() {
        Map<String, Report> reports = new TreeMap<>();
        for (Method method : SampleReports.class.getMethods()) {
            if (Modifier.isStatic(method.getModifiers()) && method.getParameterCount() == 0
                    && method.getReturnType() == Report.class) {
                try {
                    reports.put(method.getName(), (Report) method.invoke(null));
                } catch (ReflectiveOperationException e) {
                    throw new IllegalStateException("The sample report " + method.getName() + " failed.", e);
                }
            }
        }
        reports.put("withQuality(minimalQuality)", withQuality(minimalQuality()));
        reports.put("withQuality(failingQuality)", withQuality(failingQuality()));
        reports.put("failedOnQuality(failingQuality, quality:80)", failedOnQuality(failingQuality(), "quality:80"));
        return reports;
    }
}
