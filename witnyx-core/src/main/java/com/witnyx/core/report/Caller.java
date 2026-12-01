package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.regex.Pattern;

/**
 * Who ran the check (spec §12.1): {@code human}, {@code ci} or {@code agent}, as
 * {@code com.witnyx.core.agent.CallerDetector} decided, or {@code unknown} when a library caller did not say.
 * {@code name} is the agent or CI system when known. {@code detectedBy} names the flag or environment variable that
 * decided, such as {@code flag:--agent} or {@code env:CLAUDECODE}, or {@code mcp} for a call through
 * {@code witnyx mcp}; null when nothing did.
 *
 * <p>The name is outside text: an environment variable, or an MCP client's {@code clientInfo.name} (Plan 5 ruling
 * 7). Only a plain name is kept, the one report-v1.json allows (Plan 4A ruling 12); any other becomes null, in every
 * factory and in the constructor itself.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Caller(String type, String name, String detectedBy) {

    /** What a name must look like: report-v1.json's {@code caller.name} pattern. */
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    public Caller {
        name = name != null && NAME.matcher(name).matches() ? name : null;
    }

    public static Caller unknown() {
        return new Caller("unknown", null, null);
    }

    /** @param detectedBy the flag or variable that ruled out an agent; null when nothing did */
    public static Caller human(String detectedBy) {
        return new Caller("human", null, detectedBy);
    }

    /** @param name the CI system, such as {@code github-actions}; null when unknown or not a plain name */
    public static Caller ci(String name, String detectedBy) {
        return new Caller("ci", name, detectedBy);
    }

    /** @param name the agent, such as {@code claude-code}; null when unknown or not a plain name */
    public static Caller agent(String name, String detectedBy) {
        return new Caller("agent", name, detectedBy);
    }

    /**
     * Whether an AI agent ran the check: the CLI then uses agent mode, and the report carries the agent notes
     * (spec §12.2, §12.3). Not part of the JSON.
     */
    @JsonIgnore
    public boolean isAgent() {
        return "agent".equals(type);
    }
}
