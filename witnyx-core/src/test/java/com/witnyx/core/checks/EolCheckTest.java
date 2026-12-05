package com.witnyx.core.checks;

import com.witnyx.core.feeds.eol.EolCatalog;
import com.witnyx.core.feeds.eol.EolProduct;
import com.witnyx.core.feeds.eol.EolProductMap;
import com.witnyx.core.feeds.eol.EolRelease;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.policy.SupportUntil;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Severity;
import com.witnyx.core.report.SupportPeriod;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Instant;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class EolCheckTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 14);

    private static EolRelease release(String name, String released, boolean isEol, String eolFrom, String eoesFrom,
                                      String latest) {
        return new EolRelease(name, released == null ? null : LocalDate.parse(released), isEol,
                eolFrom == null ? null : LocalDate.parse(eolFrom), eoesFrom == null ? null : LocalDate.parse(eoesFrom),
                latest);
    }

    private static final EolProduct SPRING = new EolProduct("spring-framework", "Spring Framework",
            "https://endoflife.date/spring-framework", List.of(
            release("7.0", "2025-11-30", false, "2027-07-31", "2028-07-31", "7.0.10"),
            release("6.2", "2024-11-30", true, "2026-06-30", "2032-06-30", "6.2.19"),
            release("6.0", "2022-11-16", true, "2024-06-30", "2025-08-31", "6.0.23"),
            release("4.3", "2016-06-10", true, "2020-12-31", null, "4.3.30")));
    private static final EolProduct LOG4J = new EolProduct("log4j", "Apache Log4j", null, List.of(
            release("2", "2014-07-12", false, null, null, "2.25.2"),
            release("2.12", "2019-06-23", true, "2021-12-14", null, "2.12.4"),
            release("1", "2001-01-08", true, "2015-10-15", null, null)));
    private static final EolProduct EXAMPLE = new EolProduct("example-framework", "Example Framework", null, List.of(
            release("4", "2026-03-01", false, null, null, "4.0.2"),
            release("3", "2024-03-01", false, "2027-01-31", null, "3.2.5"),
            release("1", "2019-01-01", true, null, null, null)));

    private static final EolCatalog CATALOG = new EolCatalog(
            Map.of("spring-framework", SPRING, "log4j", LOG4J, "example-framework", EXAMPLE),
            Map.of("pkg:maven/org.springframework/spring-core", "spring-framework",
                    "pkg:maven/org.springframework/spring-beans", "spring-framework",
                    "pkg:maven/org.apache.logging.log4j/log4j-core", "log4j",
                    "pkg:maven/com.example/example-core", "example-framework"),
            NOW, false, null);

    private static final EolCheck CHECK = new EolCheck(EolProductMap.parse("{\"overrides\": []}"));

    private static List<Finding> run(String... purls) {
        return CHECK.run(CheckContext.of(components(purls), NOW).withEol(CATALOG));
    }

    private static List<Component> components(String... purls) {
        return Arrays.stream(purls).map(Purl::parse)
                .map(p -> new Component(p.canonical(), p.name(), p.version(), p, null, List.of(), Map.of()))
                .toList();
    }

    /** The check with the support period declared to end on {@code until}, a month or a day (Plan X6). */
    private static CheckContext context(String until, String... purls) {
        return CheckContext.of(components(purls), NOW).withEol(CATALOG)
                .withSupportUntil(SupportUntil.parse(until).orElseThrow());
    }

    private static List<Finding> runUntil(String until, String... purls) {
        return CHECK.run(context(until, purls));
    }

    @Test
    void reportsACyclePastEndOfLifeWithTheOldestSupportedRelease() {
        assertThat(run("pkg:maven/org.springframework/spring-core@6.0.23")).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("eol:spring-framework@6.0");
            assertThat(f.kind()).isEqualTo(FindingKind.EOL);
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.details()).containsExactly(
                    Map.entry("product", "Spring Framework"),
                    Map.entry("productId", "spring-framework"),
                    Map.entry("cycle", "6.0"),
                    Map.entry("eolFrom", "2024-06-30"),
                    Map.entry("oldestSupported", "7.0"),
                    Map.entry("source", "https://endoflife.date/spring-framework"));
            assertThat(f.fix().action()).isEqualTo("upgrade");
            assertThat(f.fix().to()).isEqualTo("7.0.10");
            assertThat(f.docsUrl()).isEqualTo(EolCheck.DOCS_URL);
        });
    }

    @Test
    void mentionsPaidExtendedSupportThatIsStillRunning() {
        assertThat(run("pkg:maven/org.springframework/spring-beans@6.2.5")).singleElement()
                .satisfies(f -> assertThat(f.details()).containsEntry("extendedSupportUntil", "2032-06-30"));
    }

    @Test
    void usesTheLongestMatchingCycle() {
        assertThat(run("pkg:maven/org.apache.logging.log4j/log4j-core@2.12.4")).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("eol:log4j@2.12");
            // Nothing newer than 2.12 is supported except the "2" line, released earlier.
            assertThat(f.fix().to()).isEqualTo("2.25.2");
        });
        assertThat(run("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1")).isEmpty();
    }

    @Test
    void warnsWhenEndOfLifeIsWithinNinetyDays() {
        assertThat(run("pkg:maven/com.example/example-core@3.2.1")).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.INFO);
            assertThat(f.details()).containsEntry("eolFrom", "2027-01-31").doesNotContainKey("oldestSupported");
            // The cycle is still supported, so no release to move to is looked for (ruling 9).
            assertThat(f.fix()).isEqualTo(Fix.investigate());
        });
    }

    @Test
    void treatsEndOfLifeWithoutADateAsPast() {
        assertThat(run("pkg:maven/com.example/example-core@1.9")).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.details()).doesNotContainKey("eolFrom").containsEntry("oldestSupported", "3");
        });
    }

    @Test
    void withoutASupportPeriodACycleBeyondNinetyDaysHasNoFinding() {
        assertThat(run("pkg:maven/org.springframework/spring-core@7.0.1")).isEmpty();
        assertThat(CHECK.supportPeriod(CheckContext.of(components("pkg:maven/org.springframework/spring-core@7.0.1"),
                NOW).withEol(CATALOG))).isNull();
    }

    @Test
    void aCycleThatEndsBeforeTheSupportPeriodIsInfoWithTheMarker() {
        assertThat(runUntil("2031-12", "pkg:maven/org.springframework/spring-core@7.0.1")).singleElement()
                .satisfies(f -> {
                    assertThat(f.id()).isEqualTo("eol:spring-framework@7.0");
                    assertThat(f.kind()).isEqualTo(FindingKind.EOL);
                    assertThat(f.severity()).isEqualTo(Severity.INFO);
                    assertThat(f.details()).containsExactly(
                            Map.entry("product", "Spring Framework"),
                            Map.entry("productId", "spring-framework"),
                            Map.entry("cycle", "7.0"),
                            Map.entry("eolFrom", "2027-07-31"),
                            Map.entry("extendedSupportUntil", "2028-07-31"),
                            Map.entry("beforeSupportPeriodEnd", "2031-12"),
                            Map.entry("source", "https://endoflife.date/spring-framework"));
                    // Still supported: no release to move to is looked for, as for the 90-day finding.
                    assertThat(f.fix()).isEqualTo(Fix.investigate());
                    assertThat(ReportFindings.isBeforeSupportPeriodEnd(f)).isTrue();
                    assertThat(ReportFindings.isPastEndOfLife(f)).isFalse();
                });
    }

    @Test
    void pastAndNinetyDayFindingsKeepTheirSeverityAndGetTheMarker() {
        List<Finding> findings = runUntil("2031-12", "pkg:maven/org.springframework/spring-core@6.0.23",
                "pkg:maven/com.example/example-core@3.2.1");

        assertThat(findings).extracting(Finding::id, Finding::severity).containsExactly(
                tuple("eol:spring-framework@6.0", Severity.HIGH),
                tuple("eol:example-framework@3", Severity.INFO));
        assertThat(findings)
                .allSatisfy(f -> assertThat(f.details()).containsEntry("beforeSupportPeriodEnd", "2031-12"));
        // The past finding keeps its upgrade, as without a support period.
        assertThat(findings.getFirst().fix().to()).isEqualTo("7.0.10");
    }

    @Test
    void aNinetyDayFindingThatEndsAfterANearSupportEndHasNoMarker() {
        // example-framework 3 ends on 2027-01-31, within 90 days, but after a support period that ends in 2026-12.
        assertThat(runUntil("2026-12", "pkg:maven/com.example/example-core@3.2.1")).singleElement()
                .satisfies(f -> {
                    assertThat(f.severity()).isEqualTo(Severity.INFO);
                    assertThat(f.details()).doesNotContainKey("beforeSupportPeriodEnd");
                });
    }

    @Test
    void theLastDayOfTheMonthCountsAndTheFirstDayOfTheNextDoesNot() {
        String spring7 = "pkg:maven/org.springframework/spring-core@7.0.1"; // ends on 2027-07-31

        assertThat(runUntil("2027-07", spring7)).singleElement()
                .satisfies(f -> assertThat(f.details()).containsEntry("beforeSupportPeriodEnd", "2027-07"));
        assertThat(runUntil("2027-06", spring7)).isEmpty();
        assertThat(runUntil("2027-07-31", spring7)).singleElement()
                .satisfies(f -> assertThat(f.details()).containsEntry("beforeSupportPeriodEnd", "2027-07-31"));
        assertThat(runUntil("2027-07-30", spring7)).isEmpty();
    }

    @Test
    void aCycleWithNoPublishedEndIsNotComparedButOnePastByItsFlagIs() {
        assertThat(runUntil("2031-12", "pkg:maven/com.example/example-core@4.0.1",
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1")).isEmpty();
        assertThat(runUntil("2031-12", "pkg:maven/com.example/example-core@1.9")).singleElement()
                .satisfies(f -> {
                    assertThat(f.severity()).isEqualTo(Severity.HIGH);
                    assertThat(f.details()).containsEntry("beforeSupportPeriodEnd", "2031-12");
                });
    }

    @Test
    void countsTheComparedComponentsOnceEachAndAgreesWithTheMarkers() {
        String[] purls = {
                "pkg:maven/org.springframework/spring-core@7.0.1",
                "pkg:maven/org.springframework/spring-beans@7.0.1",
                "pkg:maven/org.springframework/spring-core@7.0.1", // listed twice: one finding, counted once
                "pkg:maven/org.springframework/spring-core@6.0.23",
                "pkg:maven/com.example/example-core@4.0.1", // no published end date
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", // no published end date
                "pkg:npm/left-pad@1.3.0"}; // unknown to endoflife.date

        assertThat(CHECK.supportPeriod(context("2031-12", purls))).isEqualTo(new SupportPeriod("2031-12", 3, 3));
        assertThat(runUntil("2031-12", purls)).filteredOn(ReportFindings::isBeforeSupportPeriodEnd).hasSize(3);
        assertThat(CHECK.supportPeriod(context("2027-06", purls))).isEqualTo(new SupportPeriod("2027-06", 3, 1));
        assertThat(runUntil("2027-06", purls)).filteredOn(ReportFindings::isBeforeSupportPeriodEnd).hasSize(1);
    }

    @Test
    void withoutEndOfLifeDataOnlyTheDeclaredEndIsReported() {
        CheckContext noData = CheckContext.of(components("pkg:maven/org.springframework/spring-core@7.0.1"), NOW)
                .withSupportUntil(SupportUntil.parse("2031-12").orElseThrow());

        assertThat(CHECK.supportPeriod(noData)).isEqualTo(SupportPeriod.notCompared("2031-12"));
        assertThat(CHECK.run(noData)).isEmpty();
    }

    @Test
    void findsNothingForUnknownProductsVersionsOrMissingData() {
        assertThat(run("pkg:npm/left-pad@1.3.0", "pkg:maven/org.springframework/spring-core@latest")).isEmpty();
        assertThat(CHECK.run(CheckContext.of(List.of(), NOW))).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "9.4.53.v20231009, 9.4.53",
            "5.0rc1, 5.0",
            "30.0.0-beta.1, 30.0.0",
            "v20.11.1, 20.11.1",
            "4.3.30.RELEASE, 4.3.30",
            "007.1, 7.1"})
    void readsTheNumericPrefixOfAVersion(String version, String expected) {
        assertThat(String.join(".", EolCheck.numericPrefix(version))).isEqualTo(expected);
    }

    @Test
    void matchesWholeSegmentsOnly() {
        List<EolRelease> releases = List.of(release("3", "2020-01-01", false, null, null, null));

        assertThat(EolCheck.cycleFor("31.0.0", releases)).isEmpty();
        assertThat(EolCheck.cycleFor("3.1.0", releases)).isPresent();
    }

    @Test
    void decidesPastEndOfLifeFromTheDateFirst() {
        assertThat(EolCheck.isPastEndOfLife(release("x", null, false, "2026-11-14", null, null), TODAY)).isTrue();
        assertThat(EolCheck.isPastEndOfLife(release("x", null, true, "2026-11-15", null, null), TODAY)).isFalse();
        assertThat(EolCheck.isPastEndOfLife(release("x", null, true, null, null, null), TODAY)).isTrue();
    }

    private static List<Finding> runWith(EolProduct product, String purlKey, String purl) {
        EolCatalog catalog = new EolCatalog(Map.of(product.slug(), product), Map.of(purlKey, product.slug()),
                NOW, false, null);
        Purl p = Purl.parse(purl);
        Component component = new Component(p.canonical(), p.name(), p.version(), p, null, List.of(), Map.of());
        return CHECK.run(CheckContext.of(List.of(component), NOW).withEol(catalog));
    }

    @Test
    void theNinetyDayWindowIncludesItsLastDay() {
        EolProduct edge = new EolProduct("edge-framework", "Edge Framework", null, List.of(
                release("2", "2025-01-01", false, TODAY.plusDays(EolCheck.SOON_DAYS).toString(), null, "2.0.9"),
                release("1", "2024-01-01", false, TODAY.plusDays(EolCheck.SOON_DAYS + 1).toString(), null, "1.0.9")));

        assertThat(runWith(edge, "pkg:maven/com.example/edge-core", "pkg:maven/com.example/edge-core@2.0.1"))
                .singleElement().satisfies(f -> assertThat(f.severity()).isEqualTo(Severity.INFO));
        assertThat(runWith(edge, "pkg:maven/com.example/edge-core", "pkg:maven/com.example/edge-core@1.0.1")).isEmpty();
    }

    @Test
    void offersASupportedCycleThatHasNoReleaseDate() {
        EolProduct undated = new EolProduct("undated-framework", "Undated Framework", null, List.of(
                release("2.0", null, false, null, null, "2.0.4"),
                release("1.0", "2020-01-01", true, "2023-01-01", null, "1.0.9")));

        assertThat(runWith(undated, "pkg:maven/com.example/undated-core", "pkg:maven/com.example/undated-core@1.0.3"))
                .singleElement().satisfies(f -> {
                    assertThat(f.severity()).isEqualTo(Severity.HIGH);
                    assertThat(f.details()).containsEntry("oldestSupported", "2.0");
                    assertThat(f.fix().to()).isEqualTo("2.0.4");
                });
    }

    @Test
    void hasNoUpgradeTargetWhenNoCycleIsSupported() {
        EolProduct retired = new EolProduct("retired-framework", "Retired Framework", null, List.of(
                release("1.0", "2020-01-01", true, "2023-01-01", null, "1.0.9")));

        assertThat(runWith(retired, "pkg:maven/com.example/retired-core", "pkg:maven/com.example/retired-core@1.0.3"))
                .singleElement().satisfies(f -> {
                    assertThat(f.severity()).isEqualTo(Severity.HIGH);
                    assertThat(f.details()).doesNotContainKey("oldestSupported");
                    assertThat(f.fix()).isEqualTo(Fix.investigate());
                });
    }

    @Test
    void comparesCycleNamesAsVersionsWhenChoosingTheUpgradeTarget() {
        List<EolRelease> releases = List.of(
                release("10.0", null, false, null, null, "10.0.1"),
                release("9.1", "2026-01-01", false, null, null, "9.1.3"),
                release("9.0", null, true, "2025-01-01", null, "9.0.9"),
                release("8.2", "2024-01-01", false, null, null, "8.2.7"));

        assertThat(EolCheck.oldestSupportedAfter(releases.get(2), releases, TODAY).map(EolRelease::name)).contains("9.1");
        EolRelease newest = release("11.0", null, true, "2026-01-01", null, null);
        assertThat(EolCheck.oldestSupportedAfter(newest, releases, TODAY).map(EolRelease::name)).contains("8.2");
    }

    @Test
    void neverPicksANonNumericCycleAsTheUpgradeTarget() {
        // endoflife.date lists moving names such as "lts" next to real cycles; none is a version to upgrade to.
        EolRelease current = release("16", "2021-04-20", true, "2023-09-11", null, "16.20.2");
        List<EolRelease> releases = List.of(
                release("lts", null, false, null, null, "22.11.0"),
                release("22", "2024-04-24", false, "2027-04-30", null, "22.11.0"),
                release("18", "2022-04-19", true, "2025-04-30", null, "18.20.5"),
                current);

        assertThat(EolCheck.oldestSupportedAfter(current, releases, TODAY).map(EolRelease::name)).contains("22");
        // Only a non-numeric cycle is supported: there is no version to name.
        assertThat(EolCheck.oldestSupportedAfter(current, List.of(releases.get(0), current), TODAY)).isEmpty();
    }
}
