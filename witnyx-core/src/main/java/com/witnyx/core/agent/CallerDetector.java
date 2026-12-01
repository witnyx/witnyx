package com.witnyx.core.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.json.JsonFields;
import com.witnyx.core.report.Caller;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Decides who runs the check (spec §12.1, Plan 3B ruling 4). The first match wins:
 * <ol>
 *   <li>{@code --agent} or {@code --no-agent};</li>
 *   <li>{@code WITNYX_AGENT}: 1 or true is an agent, 0 or false is not, anything else is ignored;</li>
 *   <li>{@code AGENT}, then {@code AI_AGENT}: any value but blank, 0 or false is an agent;</li>
 *   <li>the agent-specific variables of the bundled {@code agents.json}, in file order: any value but blank;</li>
 *   <li>otherwise not an agent: GitHub Actions or another CI system, else a person.</li>
 * </ol>
 * An agent forced by step 1 or 2 takes its name from the first of steps 3 and 4 that matches. Values are
 * stripped and compared without case. They are outside text: only a value that looks like a plain name becomes
 * the caller's name. The environment is a parameter, so tests never read the real one.
 */
public final class CallerDetector {

    static final String RESOURCE = "/com/witnyx/core/agent/agents.json";
    /** What a name taken from the environment must look like; any other value is left out of the report. */
    static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    private static final String FORCE_VARIABLE = "WITNYX_AGENT";
    private static final List<String> GENERIC_VARIABLES = List.of("AGENT", "AI_AGENT");
    private static final Set<String> ON = Set.of("1", "true");
    private static final Set<String> OFF = Set.of("0", "false");

    /** One agent-specific variable: set to any value that is not blank, it names the agent. */
    record KnownAgent(String variable, String agent, String product) {
    }

    private final List<KnownAgent> agents;

    private CallerDetector(List<KnownAgent> agents) {
        this.agents = List.copyOf(agents);
    }

    /**
     * The detector with the variables shipped in {@code agents.json}. A missing or broken file throws an
     * IllegalStateException or IllegalArgumentException: an ordinary exception, never an Error.
     */
    public static CallerDetector bundled() {
        try (InputStream in = CallerDetector.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + RESOURCE);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Reads an {@code agents.json} document. Package-private for tests. */
    static CallerDetector parse(String json) {
        JsonNode root;
        try {
            root = new ObjectMapper().readTree(json);
        } catch (IOException e) {
            throw new IllegalArgumentException("agents.json is not valid JSON: " + e.getMessage(), e);
        }
        List<KnownAgent> agents = new ArrayList<>();
        for (JsonNode entry : root.path("agents")) {
            String variable = JsonFields.textOrNull(entry, "variable");
            String agent = JsonFields.textOrNull(entry, "agent");
            String product = JsonFields.textOrNull(entry, "product");
            if (variable == null || agent == null || product == null || !NAME.matcher(agent).matches()) {
                throw new IllegalArgumentException("Invalid agents.json entry: " + entry);
            }
            agents.add(new KnownAgent(variable, agent, product));
        }
        if (agents.isEmpty()) {
            throw new IllegalArgumentException("agents.json lists no agents");
        }
        return new CallerDetector(agents);
    }

    /**
     * @param agentFlag   true for {@code --agent}, false for {@code --no-agent}, null when neither was given
     * @param environment the environment variables; null counts as none
     */
    public Caller detect(Boolean agentFlag, Map<String, String> environment) {
        Map<String, String> env = environment == null ? Map.of() : environment;
        if (agentFlag != null) {
            return agentFlag ? forcedAgent(env, "flag:--agent") : notAnAgent(env, "flag:--no-agent");
        }
        String forced = normalised(env.get(FORCE_VARIABLE));
        if (ON.contains(forced)) {
            return forcedAgent(env, "env:" + FORCE_VARIABLE);
        }
        if (OFF.contains(forced)) {
            return notAnAgent(env, "env:" + FORCE_VARIABLE);
        }
        return fromAgentVariables(env).orElseGet(() -> notAnAgent(env, null));
    }

    /** Steps 1 and 2: an agent whatever the variables say, named by the first of steps 3 and 4 that matches. */
    private Caller forcedAgent(Map<String, String> env, String detectedBy) {
        return Caller.agent(fromAgentVariables(env).map(Caller::name).orElse(null), detectedBy);
    }

    /** Steps 3 and 4: AGENT, AI_AGENT, then the agent-specific variables in file order. */
    private Optional<Caller> fromAgentVariables(Map<String, String> env) {
        for (String variable : GENERIC_VARIABLES) {
            String value = env.get(variable);
            String normalised = normalised(value);
            if (!normalised.isEmpty() && !OFF.contains(normalised)) {
                return Optional.of(Caller.agent(genericName(value), "env:" + variable));
            }
        }
        for (KnownAgent known : agents) {
            String value = env.get(known.variable());
            if (value != null && !value.isBlank()) {
                return Optional.of(Caller.agent(known.agent(), "env:" + known.variable()));
            }
        }
        return Optional.empty();
    }

    /** Step 5. {@code ruledOutBy} is the flag or variable that said "not an agent"; null when none did. */
    private static Caller notAnAgent(Map<String, String> env, String ruledOutBy) {
        if ("true".equals(normalised(env.get("GITHUB_ACTIONS")))) {
            return Caller.ci("github-actions", "env:GITHUB_ACTIONS");
        }
        if (ON.contains(normalised(env.get("CI")))) {
            return Caller.ci(null, "env:CI");
        }
        return Caller.human(ruledOutBy);
    }

    /** The stripped value of AGENT or AI_AGENT as a name; null when it is 1, true or not a plain name. */
    private static String genericName(String value) {
        String stripped = value.strip();
        boolean plain = NAME.matcher(stripped).matches() && !ON.contains(stripped.toLowerCase(Locale.ROOT));
        return plain ? stripped : null;
    }

    /** The value stripped and in lower case; "" when it is missing. */
    private static String normalised(String value) {
        return value == null ? "" : value.strip().toLowerCase(Locale.ROOT);
    }
}
