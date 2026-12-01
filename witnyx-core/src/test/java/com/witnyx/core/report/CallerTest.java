package com.witnyx.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CallerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void eachFactoryFillsTheType() {
        assertThat(Caller.human("flag:--no-agent")).isEqualTo(new Caller("human", null, "flag:--no-agent"));
        assertThat(Caller.ci("github-actions", "env:GITHUB_ACTIONS"))
                .isEqualTo(new Caller("ci", "github-actions", "env:GITHUB_ACTIONS"));
        assertThat(Caller.agent("claude-code", "env:CLAUDECODE"))
                .isEqualTo(new Caller("agent", "claude-code", "env:CLAUDECODE"));
    }

    @Test
    void onlyAnAgentIsAnAgent() {
        assertThat(Caller.agent(null, "flag:--agent").isAgent()).isTrue();
        assertThat(Caller.human(null).isAgent()).isFalse();
        assertThat(Caller.ci(null, "env:CI").isAgent()).isFalse();
        assertThat(Caller.unknown().isAgent()).isFalse();
    }

    @Test
    void theJsonHasNoAgentFlagAndLeavesOutWhatIsUnknown() throws Exception {
        assertThat(MAPPER.writeValueAsString(Caller.agent("claude-code", "env:CLAUDECODE")))
                .isEqualTo("{\"type\":\"agent\",\"name\":\"claude-code\",\"detectedBy\":\"env:CLAUDECODE\"}");
        assertThat(MAPPER.writeValueAsString(Caller.human(null))).isEqualTo("{\"type\":\"human\"}");
    }

    /** Names that are outside text and not plain: an MCP client can send any of them (Plan 5 ruling 7). */
    private static final List<String> HOSTILE = List.of("", " ", "claude code", "-dash-first", ".dot-first",
            "a".repeat(65), "claude-code" + (char) 0x0A, "x" + (char) 0x1B + "[31m", "evil" + (char) 0x202E + "txt",
            "caf" + (char) 0xE9, "a/b", "a:b", "agent" + Character.toString(0xE0041), "<script>");

    @Test
    void aNameThatIsNotPlainIsLeftOutByEveryFactoryAndTheConstructor() {
        for (String name : HOSTILE) {
            assertThat(Caller.agent(name, "mcp")).as("%s", name.codePoints().boxed().toList())
                    .isEqualTo(Caller.agent(null, "mcp"));
            assertThat(Caller.ci(name, "env:CI").name()).isNull();
            assertThat(new Caller("agent", name, "mcp").name()).isNull();
        }
    }

    @Test
    void aPlainNameIsKept() {
        for (String name : List.of("claude-code", "Cursor", "my_agent.v2-beta", "a", "9", "a".repeat(64))) {
            assertThat(Caller.agent(name, "mcp").name()).isEqualTo(name);
            assertThat(Caller.ci(name, "env:CI").name()).isEqualTo(name);
        }
    }

    @Test
    void aLeftOutNameIsLeftOutOfTheJson() throws Exception {
        assertThat(MAPPER.writeValueAsString(Caller.agent("claude code", "mcp")))
                .isEqualTo("{\"type\":\"agent\",\"detectedBy\":\"mcp\"}");
    }
}
