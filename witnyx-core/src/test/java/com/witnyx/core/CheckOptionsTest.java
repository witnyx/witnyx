package com.witnyx.core;

import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.Caller;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CheckOptionsTest {

    @Test
    void keepsFailOnRulesSortedAndUnmodifiable() {
        CheckOptions options = new CheckOptions(Set.of(FailOnRule.quality(80), FailOnRule.EOL, FailOnRule.EXPLOITED),
                false, false, "bom.json", Caller.unknown());

        assertThat(options.failOn()).containsExactly(FailOnRule.EXPLOITED, FailOnRule.EOL, FailOnRule.quality(80));
        assertThatThrownBy(() -> options.failOn().add(FailOnRule.HIGH)).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void defaultsToExploited() {
        assertThat(new CheckOptions(null, false, false, "bom.json", null).failOn()).containsExactly(FailOnRule.EXPLOITED);
        assertThat(new CheckOptions(Set.<FailOnRule>of(), false, false, "bom.json", null).failOn())
                .containsExactly(FailOnRule.EXPLOITED);
    }

    @Test
    void refusesARuleSetThatParseWouldRefuse() {
        // FailOnRule.parse checks this for --fail-on and the config file; a library caller builds the set by hand.
        assertThatThrownBy(() -> new CheckOptions(Set.of(FailOnRule.NONE, FailOnRule.EXPLOITED), false, false,
                "bom.json", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("'none' cannot be combined with other rules.");
        assertThatThrownBy(() -> new CheckOptions(Set.of(FailOnRule.quality(80), FailOnRule.quality(60)), false,
                false, "bom.json", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Only one quality:<min %> rule is allowed.");
    }

    @Test
    void aMissingConfigMeansTheEmptyOne() {
        CheckOptions options = new CheckOptions(null, false, false, "bom.json", null);

        assertThat(options.config()).isSameAs(WitnyxConfig.EMPTY);
        assertThat(options.repoDir()).isNull();
        assertThat(options.securityTxtUrl()).isNull();
    }

    @Test
    void keepsTheRepositoryTheSecurityTxtUrlAndTheConfig() {
        WitnyxConfig config = new WitnyxConfig(List.of("none"), null, null, List.of());
        CheckOptions options = new CheckOptions(Set.of(FailOnRule.NONE), false, false, "bom.json", Caller.unknown(),
                Duration.ofSeconds(5), Path.of("repo"), URI.create("https://example.com/.well-known/security.txt"),
                config);

        assertThat(options.repoDir()).isEqualTo(Path.of("repo"));
        assertThat(options.securityTxtUrl()).isEqualTo(URI.create("https://example.com/.well-known/security.txt"));
        assertThat(options.config()).isSameAs(config);
        assertThat(options.timeout()).isEqualTo(Duration.ofSeconds(5));
    }
}
