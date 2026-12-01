package com.witnyx.core.report;

import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class EolGroupsTest {

    @Test
    void groupsFindingsWithTheSameProductAndCycleInFirstSeenOrder() {
        List<EolGroups.EolGroup> groups = EolGroups.of(SampleReports.withGroupedEndOfLife().findings());

        // The sample's findings are in ReportFindings.ORDER, so Spring Boot's group is seen first.
        assertThat(groups)
                .extracting(EolGroups.EolGroup::product, EolGroups.EolGroup::productId, EolGroups.EolGroup::cycle)
                .containsExactly(tuple("Spring Boot", "spring-boot", "3.1"),
                        tuple("Spring Framework", "spring-framework", "6.0"));
        assertThat(groups.getFirst().findings()).hasSize(1);
        assertThat(groups.get(1).findings()).extracting(f -> f.component().name()).containsExactly(
                "org.springframework:spring-aop", "org.springframework:spring-beans",
                "org.springframework:spring-context", "org.springframework:spring-core",
                "org.springframework:spring-web");
    }

    @Test
    void keepsTheSameProductInDifferentCyclesApart() {
        List<EolGroups.EolGroup> groups = EolGroups.of(List.of(
                eol("spring-framework", "6.0", "org.springframework:spring-core"),
                eol("spring-framework", "6.1", "org.springframework:spring-web"),
                eol("spring-framework", "6.0", "org.springframework:spring-beans")));

        assertThat(groups).extracting(EolGroups.EolGroup::cycle).containsExactly("6.0", "6.1");
        assertThat(groups.getFirst().findings()).hasSize(2);
    }

    @Test
    void anEmptyListHasNoGroups() {
        assertThat(EolGroups.of(List.of())).isEmpty();
    }

    @Test
    void aGroupsFixNamesTheManifestFilesOfAllItsComponentsAtMostFive() {
        EolGroups.EolGroup group = EolGroups.of(List.of(
                eolWithFiles("org.springframework:spring-core", "core/pom.xml", "pom.xml"),
                eolWithFiles("org.springframework:spring-web", "web/pom.xml", "pom.xml"),
                eolWithFiles("org.springframework:spring-aop", "aop/pom.xml", "a/pom.xml", "b/pom.xml"))).getFirst();

        // The distinct union in finding order, cut at five, so a module's file does not vanish (ruling 8).
        assertThat(group.fix().to()).isEqualTo("7.0.10");
        assertThat(group.fix().files())
                .containsExactly("core/pom.xml", "pom.xml", "web/pom.xml", "aop/pom.xml", "a/pom.xml");
        // An "investigate" fix on the first finding gives the group no version to upgrade to.
        assertThat(EolGroups.of(List.of(eol("spring-framework", "6.0", "org.springframework:spring-core")))
                .getFirst().fix()).isEqualTo(Fix.investigate());
    }

    @Test
    void sentenceDescribesAPastEndOfLifeGroupWithItsUpgradeAndFiles() {
        EolGroups.EolGroup group = EolGroups.of(List.of(withDetails(
                eolWithFiles("org.springframework:spring-core", "core/pom.xml", "pom.xml"),
                "eolFrom", "2024-06-30", "extendedSupportUntil", "2026-06-30"))).getFirst();

        assertThat(EolGroups.sentence(group, s -> s, "->")).isEqualTo("Spring Framework 6.0 reached end of life on "
                + "2024-06-30; paid extended support until 2026-06-30 -> upgrade to 7.0.10 in core/pom.xml, pom.xml");
        assertThat(EolGroups.sentence(group, s -> "<" + s + ">", "→")).isEqualTo(
                "<Spring Framework 6.0> reached end of life on <2024-06-30>; paid extended support until "
                        + "<2026-06-30> → upgrade to <7.0.10> in <core/pom.xml>, <pom.xml>");
    }

    @Test
    void sentenceCoversAMissingDateAndAMissingFix() {
        UnaryOperator<String> plain = s -> s;
        EolGroups.EolGroup noDate = EolGroups.of(List.of(eolWithFiles("a:b"))).getFirst();
        assertThat(EolGroups.sentence(noDate, plain, "->"))
                .isEqualTo("Spring Framework 6.0 is past end of life (date not published) -> upgrade to 7.0.10");

        EolGroups.EolGroup noFix = EolGroups.of(List.of(withDetails(eol("spring-framework", "6.0", "a:b"),
                "eolFrom", "2024-06-30"))).getFirst();
        assertThat(EolGroups.sentence(noFix, plain, "->")).isEqualTo(
                "Spring Framework 6.0 reached end of life on 2024-06-30 -> no supported release listed");
    }

    @Test
    void sentenceSaysWhenAnUpcomingGroupReachesEndOfLife() {
        Finding soon = withDetails(eol("example", "3", "com.example:core"), "eolFrom", "2027-01-31");
        Finding info = new Finding(soon.id(), soon.kind(), Severity.INFO, soon.status(), soon.component(),
                soon.details(), soon.fix(), soon.docsUrl());

        assertThat(EolGroups.sentence(EolGroups.of(List.of(info)).getFirst(), s -> s, "->"))
                .isEqualTo("Spring Framework 3 reaches end of life on 2027-01-31");
    }

    private static Finding withDetails(Finding f, String... keyValues) {
        Map<String, Object> details = new LinkedHashMap<>(f.details());
        for (int i = 0; i < keyValues.length; i += 2) {
            details.put(keyValues[i], keyValues[i + 1]);
        }
        return new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), details, f.fix(), f.docsUrl());
    }

    private static Finding eol(String productId, String cycle, String name) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("product", "Spring Framework");
        details.put("productId", productId);
        details.put("cycle", cycle);
        return new Finding("eol:" + productId + "@" + cycle, FindingKind.EOL, Severity.HIGH, FindingStatus.ACTIVE,
                new ComponentRef(null, name, "6.0.0"), details, Fix.investigate(),
                "https://docs.witnyx.dev/findings/eol");
    }

    /** A Spring Framework 6.0 finding whose upgrade fix names {@code files}. */
    private static Finding eolWithFiles(String name, String... files) {
        Finding f = eol("spring-framework", "6.0", name);
        return new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                new Fix("upgrade", "7.0.10", List.of(files)), f.docsUrl());
    }
}
