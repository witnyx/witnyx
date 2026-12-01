package com.witnyx.core.policy;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FailOnRuleTest {

    private static final String SUPPORTED = "Supported values: exploited, critical, high, eol, quality:<min %>, none.";
    private static final String QUALITY_HINT = "Write quality:<min %>, for example quality:80.";

    @Test
    void defaultsToExploited() {
        assertThat(FailOnRule.parse(null)).containsExactly(FailOnRule.EXPLOITED);
        assertThat(FailOnRule.parse("  ")).containsExactly(FailOnRule.EXPLOITED);
        assertThat(FailOnRule.defaults()).containsExactly(FailOnRule.EXPLOITED);
    }

    @Test
    void parsesValuesIgnoringCaseAndSpaces() {
        assertThat(FailOnRule.parse(" Exploited ")).containsExactly(FailOnRule.EXPLOITED);
        assertThat(FailOnRule.parse("none")).containsExactly(FailOnRule.NONE);
    }

    @Test
    void rejectsUnknownValuesWithAHint() {
        assertThatThrownBy(() -> FailOnRule.parse("exploited,medium"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("Unknown value 'medium' in --fail-on.");
                    assertThat(e.hint()).isEqualTo(SUPPORTED);
                });
    }

    @Test
    void parsesRulesInDeclarationOrder() {
        assertThat(FailOnRule.parse("quality:80, eol, high,critical,exploited")).containsExactly(
                FailOnRule.EXPLOITED, FailOnRule.CRITICAL, FailOnRule.HIGH, FailOnRule.EOL, FailOnRule.quality(80));
    }

    @Test
    void namesEachRuleByItsValue() {
        assertThat(List.of(FailOnRule.EXPLOITED, FailOnRule.CRITICAL, FailOnRule.HIGH, FailOnRule.EOL, FailOnRule.NONE))
                .extracting(FailOnRule::id).containsExactly("exploited", "critical", "high", "eol", "none");
        assertThat(FailOnRule.quality(80).id()).isEqualTo("quality:80");
    }

    @Test
    void parsesAQualityMinimum() {
        assertThat(FailOnRule.parse("quality:80")).containsExactly(FailOnRule.quality(80));
        assertThat(FailOnRule.parse("Quality:0")).containsExactly(FailOnRule.quality(0));
        assertThat(FailOnRule.parse("quality:100%")).containsExactly(FailOnRule.quality(100));
        assertThat(FailOnRule.quality(80).kind()).isEqualTo(FailOnRule.Kind.QUALITY);
        assertThat(FailOnRule.quality(80).minimum()).isEqualTo(80);
        assertThat(new FailOnRule(FailOnRule.Kind.QUALITY, 50)).isEqualTo(FailOnRule.quality(50));
    }

    @Test
    void rejectsQualityWithoutAMinimum() {
        assertThatThrownBy(() -> FailOnRule.parse("quality"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("'quality' in --fail-on needs a minimum score.");
                    assertThat(e.hint()).isEqualTo(QUALITY_HINT);
                });
    }

    @ParameterizedTest
    @ValueSource(strings = {"quality:", "quality:abc", "quality:-1", "quality:101", "quality:8.5", "quality: 80",
            "quality:1000"})
    void rejectsAQualityMinimumThatIsNotAWholeNumberFrom0To100(String value) {
        assertThatThrownBy(() -> FailOnRule.parse(value))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("'" + value + "' in --fail-on is not a whole number from 0 to 100.");
                    assertThat(e.hint()).isEqualTo(QUALITY_HINT);
                });
    }

    @Test
    void acceptsOnlyOneQualityValue() {
        assertThatThrownBy(() -> FailOnRule.parse("quality:80,quality:60"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("--fail-on accepts only one quality:<min %> value.");
                });
        assertThat(FailOnRule.parse("quality:80,quality:80")).containsExactly(FailOnRule.quality(80));
    }

    @Test
    void rejectsNoneCombinedWithOtherValues() {
        for (String value : List.of("none,exploited", "exploited,none", "none,quality:50")) {
            assertThatThrownBy(() -> FailOnRule.parse(value))
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                        assertThat(e.getMessage()).isEqualTo("'none' cannot be combined with other values in --fail-on.");
                    });
        }
    }

    @Test
    void namesABadCombinationOfRules() {
        assertThat(FailOnRule.combinationProblem(List.of(FailOnRule.EXPLOITED, FailOnRule.quality(80)))).isEmpty();
        assertThat(FailOnRule.combinationProblem(List.of(FailOnRule.NONE))).isEmpty();
        assertThat(FailOnRule.combinationProblem(List.of(FailOnRule.quality(80), FailOnRule.quality(80)))).isEmpty();
        assertThat(FailOnRule.combinationProblem(List.of(FailOnRule.NONE, FailOnRule.EXPLOITED)))
                .contains("'none' cannot be combined with other rules.");
        assertThat(FailOnRule.combinationProblem(List.of(FailOnRule.quality(80), FailOnRule.quality(60))))
                .contains("Only one quality:<min %> rule is allowed.");
        // Both problems: the quality one is named first, as parse always did.
        assertThat(FailOnRule.combinationProblem(
                List.of(FailOnRule.NONE, FailOnRule.quality(80), FailOnRule.quality(60))))
                .contains("Only one quality:<min %> rule is allowed.");
    }

    @Test
    void rejectsAListWithNoValues() {
        assertThatThrownBy(() -> FailOnRule.parse(","))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("--fail-on has no values.");
                });
    }

    @Test
    void ignoresBlankTokens() {
        assertThat(FailOnRule.parse("exploited,")).containsExactly(FailOnRule.EXPLOITED);
        assertThat(FailOnRule.parse(" , exploited ")).containsExactly(FailOnRule.EXPLOITED);
    }

    @Test
    void parsesAListAndNamesItsSourceInErrors() {
        String source = "failOn in .witnyx.yml";
        assertThat(FailOnRule.parse(List.of("high", " quality:70 "), source))
                .containsExactly(FailOnRule.HIGH, FailOnRule.quality(70));
        assertThatThrownBy(() -> FailOnRule.parse(List.of("sometimes"), source))
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.getMessage())
                        .isEqualTo("Unknown value 'sometimes' in failOn in .witnyx.yml."));
        assertThatThrownBy(() -> FailOnRule.parse(List.of(), source))
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.getMessage())
                        .isEqualTo("failOn in .witnyx.yml has no values."));
    }

    @Test
    void rejectsAnInvalidMinimumWhenBuiltDirectly() {
        assertThatThrownBy(() -> FailOnRule.quality(101)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> FailOnRule.quality(-1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new FailOnRule(FailOnRule.Kind.HIGH, 5)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new FailOnRule(null, 0)).isInstanceOf(NullPointerException.class);
    }

    @Test
    void handsOutUnmodifiableSets() {
        Set<FailOnRule> parsed = FailOnRule.parse("high");
        assertThatThrownBy(() -> parsed.add(FailOnRule.EOL)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> FailOnRule.defaults().add(FailOnRule.EOL))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
