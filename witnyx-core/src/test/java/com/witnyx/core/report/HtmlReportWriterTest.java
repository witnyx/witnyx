package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class HtmlReportWriterTest {

    /** Outside text that tries every way into HTML: a tag, an attribute, a style, a script and a link. */
    private static final String EVIL = "<script>alert(1)</script>\"'><img src=x onerror=alert(1)>"
            + "<style>@import url(https://evil.example/x.css)</style><a href=\"javascript:alert(1)\">";

    /** Every element the writer itself writes; any other "<" in the page would be outside text. */
    private static final Pattern OUR_TAG = Pattern.compile(
            "<(?:!doctype html>|/?(?:html|head|meta|title|style|body|main|header|footer|section|h1|h2|h3|p|ul|ol|li"
                    + "|dl|div|dt|dd|table|thead|tbody|tr|th|td|span|strong|code|a|br)[ >])");
    private static final Pattern HREF = Pattern.compile("href=\"([^\"]*)\"");
    private static final Pattern OUR_LINK = Pattern.compile(
            "https://osv\\.dev/vulnerability/[A-Za-z0-9._:-]+|https://docs\\.witnyx\\.dev(/[a-z0-9._-]+)*/?(#[a-z0-9-]+)?");

    private final HtmlReportWriter writer = new HtmlReportWriter();

    @Test
    void everySampleIsOneFileThatLoadsNothing() {
        List<Report> reports = new ArrayList<>(SampleReports.all().values());
        reports.add(hostileHtml());
        for (Report report : reports) {
            String html = writer.write(report);
            assertThat(html).startsWith("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
                    + "<meta http-equiv=\"Content-Security-Policy\" content=\"" + HtmlReportWriter.CSP + "\">\n");
            assertThat(html).endsWith("</main>\n</body>\n</html>\n");
            assertThat(count(html, "<style>")).isEqualTo(1);
            assertThat(html).doesNotContain("<script", "<link", "<img", "<iframe", "<object", "<embed", "<form",
                    "<base", "<svg", "<meta http-equiv=\"refresh");
            assertThat(html.substring(html.indexOf("<style>"), html.indexOf("</style>"))).doesNotContain("url(", "@import");
        }
    }

    @Test
    void outsideTextNeverOpensAnElement() {
        List<Report> reports = new ArrayList<>(SampleReports.all().values());
        reports.add(hostileHtml());
        for (Report report : reports) {
            String html = writer.write(report);
            assertThat(count(html, "<")).as("every < in the page opens one of our elements")
                    .isEqualTo(count(OUR_TAG, html));
        }
    }

    @Test
    void hostileHtmlIsShownAsText() {
        String html = writer.write(hostileHtml());

        assertThat(html).contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&gt;&lt;img src=x onerror=alert(1)&gt;");
        assertThat(html).contains("<title>Release security check — &lt;script&gt;");
        assertThat(html).doesNotContain("<script", "<img", "javascript:alert(1)\"");
        assertThat(count(html, "<style")).isEqualTo(1);
    }

    @Test
    void linksGoOnlyToOsvAndOurDocs() {
        List<Report> reports = new ArrayList<>(SampleReports.all().values());
        reports.add(hostileHtml());
        for (Report report : reports) {
            Matcher m = HREF.matcher(writer.write(report));
            while (m.find()) {
                assertThat(m.group(1)).matches(OUR_LINK);
            }
        }
        String failing = writer.write(SampleReports.failing());
        assertThat(failing).contains("<a href=\"https://osv.dev/vulnerability/CVE-2021-44228\" rel=\"noreferrer\">"
                + "<code>CVE-2021-44228</code></a>");
        assertThat(failing).contains("What to do: <a href=\"https://docs.witnyx.dev/findings/exploited\" "
                + "rel=\"noreferrer\">docs.witnyx.dev/findings/exploited</a>");
    }

    @Test
    void anIdThatIsNotSafeInALinkIsShownWithoutOne() {
        String html = writer.write(hostileHtml());

        assertThat(html).contains("<li><code>x&quot; onmouseover=&quot;alert(1)</code> in ");
        assertThat(html).doesNotContain("docs.witnyx.dev.evil.example");
    }

    @Test
    void longOutsideTextIsCutLikeTheMarkdownReport() {
        Finding f = SampleReports.failing().findings().getFirst();
        Finding huge = new Finding(f.id(), f.kind(), f.severity(), f.status(),
                new ComponentRef("pkg:maven/x/x@1", "x".repeat(5000), "1"), f.details(), f.fix(), f.docsUrl());

        String html = writer.write(SampleReports.withFindings(SampleReports.failing(), List.of(huge)));

        assertThat(html).contains("<code>" + "x".repeat(MarkdownText.MAX_SPAN) + MarkdownText.SHORTENED + "</code>");
        assertThat(html).doesNotContain("x".repeat(MarkdownText.MAX_SPAN + 1));
    }

    @Test
    void anIncompleteRunIsNeverShownAsPassing() {
        String html = writer.write(SampleReports.incomplete());

        assertThat(html).contains("<li class=\"status-incomplete\"><span class=\"tag\">INCOMPLETE</span> ");
        assertThat(html).doesNotContain("class=\"status-pass\"", "No actively exploited vulnerabilities found");
        // OSV gave no answer, so its counts are not shown as 0.
        assertThat(html).contains("<tr><th scope=\"row\">Actively exploited</th><td>not checked</td></tr>",
                "<tr><th scope=\"row\">Other known vulnerabilities</th><td>not checked</td></tr>");
    }

    @Test
    void theRegulatoryNoteIsRelayedVerbatim() {
        String html = writer.write(SampleReports.failing());

        assertThat(html).contains("<p class=\"regulatory\">" + HtmlText.escape(RegulatoryNote.TEXT) + "</p>");
    }

    @Test
    void assessmentsShowWhoApprovedThemAndUntilWhen() {
        String html = writer.write(SampleReports.assessed());

        assertThat(html).contains("<h2>Assessed as not affected</h2>", "<h2>Pending human review</h2>");
        assertThat(html).contains(": vulnerable_code_not_in_execute_path (approved by Jane Doe &lt;jane@example.com&gt; "
                + "on 2026-11-01; expires 2027-05-01)");
        assertThat(html).contains(": component_not_present (proposed by claude-code (agent); needs approvedBy from a person)");
    }

    @Test
    void everyDataSourceIsListedNotOnlyTheOnesWorthANote() {
        Report report = SampleReports.passing();
        String html = writer.write(report);

        for (DataSourceStatus source : report.dataSources()) {
            assertThat(html).contains("<tr><td><code>" + HtmlText.text(source.name()) + "</code></td>");
        }
    }

    @Test
    void everyQualityFieldIsListed() {
        QualityResult quality = SampleReports.failingQuality();
        String html = writer.write(SampleReports.withQuality(quality));

        for (FieldCoverage field : quality.fields()) {
            assertThat(html).contains("<td>" + HtmlText.text(field.label()) + "</td><td>" + HtmlText.text(field.level())
                    + "</td><td>" + field.filled() + " of " + field.expected() + "</td></tr>");
        }
        assertThat(html).contains("<p class=\"legal\">" + QualityResult.LEGAL_NOTE + "</p>");
    }

    @Test
    void aKnownMaliciousPackageSaysToRemoveIt() {
        String html = writer.write(SampleReports.malicious());

        assertThat(html).contains("<tr><th scope=\"row\">Known malicious packages</th><td>1</td></tr>");
        assertThat(html).contains("<code>flatmap-stream 0.1.1</code> (critical, known malicious package) → remove it");
    }

    @Test
    void theSupportPeriodIsShownWithHowManyComponentsWereCompared() {
        assertThat(writer.write(SampleReports.withSupportPeriodNoneFound())).contains("<h2>End of life</h2>\n"
                + "<h3 class=\"status-info\"><span class=\"tag\">INFO</span> No compared component reaches end of "
                + "life before the support period ends (2031-12)</h3>\n"
                + "<p>Compared 2 of 3 components. The other 1 could not be compared.</p>\n");
        assertThat(writer.write(SampleReports.withSupportPeriodNotCompared()))
                .contains("<span class=\"tag\">INFO</span> "
                        + "Not compared with the support period (2031-12): no end-of-life data</h3>\n</section>\n");
        assertThat(writer.write(SampleReports.withEndedSupportPeriod())).contains("<span class=\"tag\">INFO</span> "
                + "No other component reaches end of life before the support period ends (2025-06)</h3>\n"
                + "<p>Compared 1 of 3 components: 1 ends before the support period ends. The other 2 could not be "
                + "compared. The declared end of the support period, 2025-06, has passed.</p>\n");
    }

    @Test
    void saysNothingAboutASupportPeriodWhenNoneIsDeclared() {
        for (Report report : SampleReports.all().values()) {
            if (report.supportPeriod() == null) {
                assertThat(writer.write(report)).doesNotContain("support period");
            }
        }
    }

    @Test
    void noStatusIsShownByEmojiAlone() {
        for (Report report : SampleReports.all().values()) {
            assertThat(writer.write(report)).doesNotContain("✅", "❌", "⚠️");
        }
    }

    private static Report hostileHtml() {
        ComponentRef component = new ComponentRef("pkg:npm/x@1", EVIL, EVIL);
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kevDateAdded", EVIL);
        details.put("euvdId", EVIL);
        Finding exploited = new Finding(EVIL, FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE,
                component, details, new Fix("upgrade", EVIL, List.of(EVIL)), "javascript:alert(1)");
        Finding vulnerability = new Finding("x\" onmouseover=\"alert(1)", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.ACTIVE, component, Map.of(), new Fix("upgrade", EVIL, List.of()),
                "https://docs.witnyx.dev.evil.example/x");
        Finding eol = new Finding("eol:x", FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE, component,
                Map.of("product", EVIL, "productId", "x", "cycle", EVIL, "eolFrom", EVIL),
                new Fix("upgrade", EVIL, List.of(EVIL)), "https://docs.witnyx.dev/findings/eol\"><script>");
        Finding securityTxt = new Finding("disclosure:security-txt", FindingKind.DISCLOSURE, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of("status", "invalid", "problems", List.of(EVIL)),
                new Fix("edit-file", null, List.of()), "https://docs.witnyx.dev/findings/disclosure");
        Map<String, Object> assessment = new LinkedHashMap<>();
        assessment.put("justification", EVIL);
        assessment.put("note", EVIL);
        assessment.put("assessedBy", EVIL);
        assessment.put("approvedBy", EVIL);
        assessment.put("approvedOn", EVIL);
        assessment.put("expires", EVIL);
        Finding assessed = new Finding("CVE-2020-0001", FindingKind.EXPLOITED, Severity.HIGH, FindingStatus.NOT_AFFECTED,
                component, Map.of("assessment", assessment), Fix.investigate(), "https://docs.witnyx.dev/findings/exploited");
        QualityResult quality = new QualityResult(false, EVIL, EVIL, 10, 1, 10,
                List.of(new FieldCoverage("x", EVIL, EVIL, 0, 1)), List.of("x"), true, true, List.of(EVIL));
        return new Report(Report.SCHEMA, new ToolInfo("witnyx", EVIL), "2026-11-14T09:12:03Z", Caller.unknown(),
                new ProductInfo(EVIL, EVIL), new SbomInfo(EVIL, EVIL, EVIL, EVIL, 3, 1),
                new Result("fail", false, List.of("exploited", EVIL), List.of("exploited"), 1),
                new Summary(1, 1, Map.of("high", 1), 1, 0), quality,
                new DisclosureResult("no-contact", EVIL, "invalid", EVIL, EVIL),
                List.of(exploited, vulnerability, eol, securityTxt, assessed),
                List.of(DataSourceStatus.required(EVIL, EVIL, 3L, EVIL), DataSourceStatus.optional("enisa", "error", null, EVIL)),
                List.of(EVIL), RegulatoryNote.standard(), List.of());
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + 1)) {
            n++;
        }
        return n;
    }

    private static int count(Pattern pattern, String text) {
        Matcher m = pattern.matcher(text);
        int n = 0;
        while (m.find()) {
            n++;
        }
        return n;
    }

    // Spec §6, matching rules: components without a purl are counted as "not checked" and named in the report.
    @Test
    void namesTheComponentsThatWereNotChecked() {
        assertThat(writer.write(SampleReports.failing()))
                .contains("3 components, 1 not checked (no package ID or version)</dd></div>")
                .contains("<div><dt>Not checked</dt><dd><code>nested-lib 1.0.0</code></dd></div>");
    }

    @Test
    void namesTenComponentsThatWereNotCheckedAndCountsTheRest() {
        List<ComponentRef> components = IntStream.rangeClosed(1, 12)
                .mapToObj(i -> new ComponentRef(null, "lib-" + i, null))
                .toList();

        assertThat(writer.write(SampleReports.passingWithout(components)))
                .contains("<code>lib-9</code>, <code>lib-10</code> and 2 more</dd>")
                .doesNotContain("lib-11");
    }

    @Test
    void anIncompleteCheckGivesNoPackageUrlReasonAndNamesNoComponent() {
        // A required source failed, so every component is not checked, whatever its package URL.
        assertThat(writer.write(SampleReports.incomplete()))
                .doesNotContain("(no package ID or version)")
                .doesNotContain("<dt>Not checked</dt>");
    }

    @Test
    void aComponentNameIsEscaped() {
        assertThat(writer.write(SampleReports.passingWithout(
                List.of(new ComponentRef(null, "<script>alert(1)</script>", null)))))
                .contains("<code>&lt;script&gt;alert(1)&lt;/script&gt;</code>")
                .doesNotContain("<script>alert(1)");
    }
}
