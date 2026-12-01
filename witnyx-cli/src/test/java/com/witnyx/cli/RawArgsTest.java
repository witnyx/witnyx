package com.witnyx.cli;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RawArgsTest {

    @Test
    void neitherAgentFlagIsNull() {
        assertThat(RawArgs.agentFlag(List.of("check", "bom.json", "--strict"))).isNull();
    }

    @Test
    void readsTheAgentFlagsAsPicocliDoes() {
        assertThat(RawArgs.agentFlag(List.of("check", "--agent"))).isTrue();
        assertThat(RawArgs.agentFlag(List.of("check", "--no-agent"))).isFalse();
        // picocli: --agent=false is false, and --no-agent=false is true.
        assertThat(RawArgs.agentFlag(List.of("check", "--agent=false"))).isFalse();
        assertThat(RawArgs.agentFlag(List.of("check", "--agent=TRUE"))).isTrue();
        assertThat(RawArgs.agentFlag(List.of("check", "--no-agent=false"))).isTrue();
        assertThat(RawArgs.agentFlag(List.of("check", "--agent=maybe"))).isNull();
    }

    @Test
    void theLastAgentFlagWins() {
        assertThat(RawArgs.agentFlag(List.of("check", "--agent", "--no-agent"))).isFalse();
        assertThat(RawArgs.agentFlag(List.of("check", "--no-agent", "--agent"))).isTrue();
    }

    @Test
    void readsOutputValuesGivenEitherWay() {
        assertThat(RawArgs.outputs(List.of("check", "--output", "json=a.json", "bom.json", "--output=sarif=b.sarif")))
                .containsExactly("json=a.json", "sarif=b.sarif");
    }

    @Test
    void anOutputWithoutAValueGivesNothing() {
        assertThat(RawArgs.outputs(List.of("check", "--output"))).isEmpty();
        assertThat(RawArgs.outputs(List.of("check", "--output", "--", "json=a.json"))).isEmpty();
    }

    @Test
    void stopsAtTheEndOfOptions() {
        List<String> args = List.of("check", "--output", "json=a.json", "--", "--agent", "--output", "json=b.json");

        assertThat(RawArgs.agentFlag(args)).isNull();
        assertThat(RawArgs.outputs(args)).containsExactly("json=a.json");
    }
}
