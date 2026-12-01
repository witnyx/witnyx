package com.witnyx.core.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.report.Caller;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/** Caller detection step by step (spec §12.1, Plan 3B ruling 4). Every test passes its own environment. */
class CallerDetectorTest {

    private final CallerDetector detector = CallerDetector.bundled();

    private Caller detect(Map<String, String> environment) {
        return detector.detect(null, environment);
    }

    // The order of the steps

    @Test
    void theFirstMatchWinsInTheOrderOfRuling4() {
        Map<String, String> env = new HashMap<>(Map.of("WITNYX_AGENT", "1", "AGENT", "goose",
                "AI_AGENT", "amp", "CLAUDECODE", "1", "CURSOR_AGENT", "1", "GITHUB_ACTIONS", "true", "CI", "true"));

        assertThat(detector.detect(false, env)).isEqualTo(Caller.ci("github-actions", "env:GITHUB_ACTIONS"));
        assertThat(detector.detect(true, env)).isEqualTo(Caller.agent("goose", "flag:--agent"));
        assertThat(detect(env)).isEqualTo(Caller.agent("goose", "env:WITNYX_AGENT"));
        env.remove("WITNYX_AGENT");
        assertThat(detect(env)).isEqualTo(Caller.agent("goose", "env:AGENT"));
        env.remove("AGENT");
        assertThat(detect(env)).isEqualTo(Caller.agent("amp", "env:AI_AGENT"));
        env.remove("AI_AGENT");
        assertThat(detect(env)).isEqualTo(Caller.agent("claude-code", "env:CLAUDECODE"));
        env.remove("CLAUDECODE");
        assertThat(detect(env)).isEqualTo(Caller.agent("cursor", "env:CURSOR_AGENT"));
        env.remove("CURSOR_AGENT");
        assertThat(detect(env)).isEqualTo(Caller.ci("github-actions", "env:GITHUB_ACTIONS"));
        env.remove("GITHUB_ACTIONS");
        assertThat(detect(env)).isEqualTo(Caller.ci(null, "env:CI"));
        env.remove("CI");
        assertThat(detect(env)).isEqualTo(Caller.human(null));
    }

    // Step 1: --agent and --no-agent

    @Test
    void theAgentFlagMakesAnAgentWhateverTheEnvironmentSays() {
        Map<String, String> env = Map.of("WITNYX_AGENT", "0", "GITHUB_ACTIONS", "true", "CI", "true");

        assertThat(detector.detect(true, env)).isEqualTo(Caller.agent(null, "flag:--agent"));
    }

    @Test
    void theAgentFlagTakesTheNameOfTheFirstAgentVariableThatMatches() {
        assertThat(detector.detect(true, Map.of("CLAUDECODE", "1")))
                .isEqualTo(Caller.agent("claude-code", "flag:--agent"));
        assertThat(detector.detect(true, Map.of("AI_AGENT", "amp", "CLAUDECODE", "1")))
                .isEqualTo(Caller.agent("amp", "flag:--agent"));
        // AGENT=1 matches first and names no agent, so CLAUDECODE does not name it either.
        assertThat(detector.detect(true, Map.of("AGENT", "1", "CLAUDECODE", "1")))
                .isEqualTo(Caller.agent(null, "flag:--agent"));
    }

    @Test
    void theNoAgentFlagMakesAPersonWhateverTheAgentVariablesSay() {
        Map<String, String> env = Map.of("WITNYX_AGENT", "1", "AGENT", "goose", "CLAUDECODE", "1");

        assertThat(detector.detect(false, env)).isEqualTo(Caller.human("flag:--no-agent"));
    }

    @Test
    void theNoAgentFlagStillRecognisesCi() {
        assertThat(detector.detect(false, Map.of("GITHUB_ACTIONS", "true", "CLAUDECODE", "1")))
                .isEqualTo(Caller.ci("github-actions", "env:GITHUB_ACTIONS"));
        assertThat(detector.detect(false, Map.of("CI", "1", "CLAUDECODE", "1")))
                .isEqualTo(Caller.ci(null, "env:CI"));
    }

    // Step 2: WITNYX_AGENT

    @ParameterizedTest
    @ValueSource(strings = {"1", "true", "TRUE", " True "})
    void witnyxAgentOnMakesAnAgent(String value) {
        assertThat(detect(Map.of("WITNYX_AGENT", value, "CI", "true")))
                .isEqualTo(Caller.agent(null, "env:WITNYX_AGENT"));
        assertThat(detect(Map.of("WITNYX_AGENT", value, "CURSOR_AGENT", "1")))
                .isEqualTo(Caller.agent("cursor", "env:WITNYX_AGENT"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "false", "FALSE", " 0 "})
    void witnyxAgentOffMakesAPerson(String value) {
        assertThat(detect(Map.of("WITNYX_AGENT", value, "AGENT", "goose", "CLAUDECODE", "1")))
                .isEqualTo(Caller.human("env:WITNYX_AGENT"));
        assertThat(detect(Map.of("WITNYX_AGENT", value, "CI", "true", "CLAUDECODE", "1")))
                .isEqualTo(Caller.ci(null, "env:CI"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "  ", "yes", "no", "on", "2", "agent"})
    void otherWitnyxAgentValuesAreIgnored(String value) {
        assertThat(detect(Map.of("WITNYX_AGENT", value, "CLAUDECODE", "1")))
                .isEqualTo(Caller.agent("claude-code", "env:CLAUDECODE"));
        assertThat(detect(Map.of("WITNYX_AGENT", value))).isEqualTo(Caller.human(null));
    }

    // Step 3: AGENT, then AI_AGENT

    @Test
    void theGenericVariablesNameTheAgentAgentFirst() {
        assertThat(detect(Map.of("AGENT", "goose"))).isEqualTo(Caller.agent("goose", "env:AGENT"));
        assertThat(detect(Map.of("AI_AGENT", "amp"))).isEqualTo(Caller.agent("amp", "env:AI_AGENT"));
        assertThat(detect(Map.of("AGENT", "goose", "AI_AGENT", "amp")))
                .isEqualTo(Caller.agent("goose", "env:AGENT"));
    }

    @Test
    void theGenericVariablesComeBeforeTheAgentSpecificOnes() {
        assertThat(detect(Map.of("AI_AGENT", "amp", "CLAUDECODE", "1")))
                .isEqualTo(Caller.agent("amp", "env:AI_AGENT"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "0", "false", "FALSE", " false "})
    void blankZeroAndFalseGenericValuesAreIgnored(String value) {
        assertThat(detect(Map.of("AGENT", value, "AI_AGENT", "amp")))
                .isEqualTo(Caller.agent("amp", "env:AI_AGENT"));
        assertThat(detect(Map.of("AI_AGENT", value, "CLAUDECODE", "1")))
                .isEqualTo(Caller.agent("claude-code", "env:CLAUDECODE"));
        assertThat(detect(Map.of("AGENT", value, "AI_AGENT", value))).isEqualTo(Caller.human(null));
    }

    @ParameterizedTest
    @ValueSource(strings = {"1", "true", "TRUE"})
    void oneOrTrueMakesAnAgentWithoutAName(String value) {
        assertThat(detect(Map.of("AGENT", value))).isEqualTo(Caller.agent(null, "env:AGENT"));
    }

    @Test
    void aGenericNameIsStrippedAndMayUseDotsUnderscoresAndDashes() {
        assertThat(detect(Map.of("AGENT", " goose\n"))).isEqualTo(Caller.agent("goose", "env:AGENT"));
        assertThat(detect(Map.of("AGENT", "my_agent.v2-beta")))
                .isEqualTo(Caller.agent("my_agent.v2-beta", "env:AGENT"));
        String longest = "a" + "b".repeat(63);
        assertThat(detect(Map.of("AGENT", longest))).isEqualTo(Caller.agent(longest, "env:AGENT"));
    }

    static Stream<String> hostileNames() {
        return Stream.of(
                "claude\ncode",                       // a line break would forge a line in a log
                "claude" + (char) 0x202E + "code",    // right-to-left override reorders what a reader sees
                (char) 0x202E + "edoc",
                "a".repeat(65),                       // one character over the limit
                (char) 0x1B + "[31mclaude",           // a terminal escape sequence
                "claude" + (char) 0 + "code",
                "claude" + (char) 0x200D,             // zero-width joiner
                "cl" + (char) 0xE9 + "ude",           // not ASCII
                "claude code",
                "-claude",
                ".claude",
                "../claude");
    }

    @ParameterizedTest(name = "hostile value {index}")
    @MethodSource("hostileNames")
    void aValueThatIsNotAPlainNameIsLeftOut(String value) {
        // Still an agent: only the name, which is outside text, is dropped.
        assertThat(detect(Map.of("AGENT", value))).isEqualTo(Caller.agent(null, "env:AGENT"));
        assertThat(detect(Map.of("AI_AGENT", value))).isEqualTo(Caller.agent(null, "env:AI_AGENT"));
        assertThat(detector.detect(true, Map.of("AGENT", value))).isEqualTo(Caller.agent(null, "flag:--agent"));
    }

    // Step 4: the agent-specific variables of agents.json

    @ParameterizedTest
    @CsvSource({"CLAUDECODE, claude-code", "CURSOR_AGENT, cursor", "GEMINI_CLI, gemini-cli", "CODEX_SANDBOX, codex"})
    void recognisesEachBundledAgent(String variable, String agent) {
        assertThat(detect(Map.of(variable, "1"))).isEqualTo(Caller.agent(agent, "env:" + variable));
    }

    @Test
    void anyValueThatIsNotBlankCountsForAnAgentSpecificVariable() {
        assertThat(detect(Map.of("CODEX_SANDBOX", "seatbelt"))).isEqualTo(Caller.agent("codex", "env:CODEX_SANDBOX"));
        // Unlike AGENT, 0 is not special here (ruling 4): the agent sets the variable, a person does not.
        assertThat(detect(Map.of("CLAUDECODE", "0"))).isEqualTo(Caller.agent("claude-code", "env:CLAUDECODE"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "  "})
    void aBlankAgentSpecificVariableIsIgnored(String value) {
        assertThat(detect(Map.of("CLAUDECODE", value))).isEqualTo(Caller.human(null));
    }

    @Test
    void theAgentSpecificVariablesAreReadInFileOrder() {
        Map<String, String> env = new HashMap<>(Map.of("CODEX_SANDBOX", "1", "GEMINI_CLI", "1",
                "CURSOR_AGENT", "1", "CLAUDECODE", "1"));

        assertThat(detect(env).name()).isEqualTo("claude-code");
        env.remove("CLAUDECODE");
        assertThat(detect(env).name()).isEqualTo("cursor");
        env.remove("CURSOR_AGENT");
        assertThat(detect(env).name()).isEqualTo("gemini-cli");
        env.remove("GEMINI_CLI");
        assertThat(detect(env).name()).isEqualTo("codex");
    }

    // Step 5: not an agent

    @ParameterizedTest
    @ValueSource(strings = {"true", "TRUE", " true "})
    void gitHubActionsIsCi(String value) {
        assertThat(detect(Map.of("GITHUB_ACTIONS", value)))
                .isEqualTo(Caller.ci("github-actions", "env:GITHUB_ACTIONS"));
        assertThat(detect(Map.of("GITHUB_ACTIONS", value, "CI", "true")))
                .isEqualTo(Caller.ci("github-actions", "env:GITHUB_ACTIONS"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"true", "1", "TRUE"})
    void ciTrueOrOneIsCi(String value) {
        assertThat(detect(Map.of("CI", value))).isEqualTo(Caller.ci(null, "env:CI"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "false", "0", "yes"})
    void otherCiValuesMakeAPerson(String value) {
        assertThat(detect(Map.of("CI", value, "GITHUB_ACTIONS", value))).isEqualTo(Caller.human(null));
    }

    @Test
    void anAgentInCiIsAnAgent() {
        assertThat(detect(Map.of("CLAUDECODE", "1", "GITHUB_ACTIONS", "true", "CI", "true")))
                .isEqualTo(Caller.agent("claude-code", "env:CLAUDECODE"));
    }

    @Test
    void nothingSetIsAPerson() {
        assertThat(detect(Map.of())).isEqualTo(Caller.human(null));
        assertThat(detect(null)).isEqualTo(Caller.human(null));
        assertThat(detect(Map.of("PATH", "/usr/bin", "TERM", "xterm"))).isEqualTo(Caller.human(null));
    }

    // The data file

    @Test
    void theBundledListRecordsWhenItWasCheckedAndEachAgent() {
        JsonNode root = TestResources.json(CallerDetector.RESOURCE);
        List<String> agents = new ArrayList<>();
        root.path("agents").forEach(a -> agents.add(a.path("variable").asText() + " " + a.path("agent").asText()
                + " " + a.path("product").asText()));

        assertThat(root.path("checked").asText()).isEqualTo("2026-11-15");
        assertThat(root.path("description").asText()).contains("re-verified before each release");
        assertThat(agents).containsExactly("CLAUDECODE claude-code Claude Code", "CURSOR_AGENT cursor Cursor",
                "GEMINI_CLI gemini-cli Gemini CLI", "CODEX_SANDBOX codex OpenAI Codex");
    }

    @Test
    void readsAnAgentListAndRefusesABrokenOne() {
        CallerDetector one = CallerDetector.parse(
                "{\"agents\": [{\"variable\": \"X_AGENT\", \"agent\": \"x\", \"product\": \"X\"}]}");
        assertThat(one.detect(null, Map.of("X_AGENT", "1"))).isEqualTo(Caller.agent("x", "env:X_AGENT"));

        assertThatIllegalArgumentException().isThrownBy(() -> CallerDetector.parse("{"));
        assertThatIllegalArgumentException().isThrownBy(() -> CallerDetector.parse("{\"agents\": []}"));
        assertThatIllegalArgumentException().isThrownBy(() -> CallerDetector.parse(
                "{\"agents\": [{\"variable\": \"X_AGENT\", \"product\": \"X\"}]}"));
        assertThatIllegalArgumentException().isThrownBy(() -> CallerDetector.parse(
                "{\"agents\": [{\"variable\": \"X_AGENT\", \"agent\": \"x agent\", \"product\": \"X\"}]}"));
    }
}
