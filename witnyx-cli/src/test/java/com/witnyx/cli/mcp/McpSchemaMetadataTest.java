package com.witnyx.cli.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The native binary can build every {@link McpSchema} type by reflection, not only the ones the native-image agent
 * saw. A client may send any of them (for example the answer to {@code roots/list}), and Jackson builds each one by
 * reflection. An SDK upgrade that adds a type fails here until the metadata is regenerated.
 */
class McpSchemaMetadataTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String METADATA =
            "META-INF/native-image/com.witnyx/witnyx-cli/reachability-metadata.json";

    private static final String REGENERATE = "Add the missing types to MCP_SCHEMA_TYPES in "
            + "witnyx-cli/src/native-image/filter-agent-metadata.py, then regenerate " + METADATA
            + " as Plan 5, Task 5, Step 4 does (the CLI tests under the native-image agent, then the script).";

    @Test
    void everyMcpSchemaTypeHasFullReflectionInTheCommittedMetadata() throws IOException {
        Map<String, JsonNode> entries = new HashMap<>();
        try (InputStream in = McpSchemaMetadataTest.class.getClassLoader().getResourceAsStream(METADATA)) {
            assertThat(in).as(METADATA + " on the class path").isNotNull();
            for (JsonNode entry : MAPPER.readTree(in).path("reflection")) {
                entries.put(entry.path("type").asText(), entry);
            }
        }

        List<Class<?>> types = nested(McpSchema.class);
        List<String> missing = new ArrayList<>();
        for (Class<?> type : types) {
            JsonNode entry = entries.get(type.getName());
            if (entry == null || !entry.path("allDeclaredConstructors").asBoolean()
                    || !entry.path("allDeclaredMethods").asBoolean() || !entry.path("allDeclaredFields").asBoolean()) {
                missing.add(type.getName());
            }
        }

        assertThat(types).as("McpSchema's nested types").hasSizeGreaterThan(50);
        assertThat(missing).as("McpSchema types without allDeclaredConstructors, allDeclaredMethods and "
                + "allDeclaredFields in the committed metadata. " + REGENERATE).isEmpty();
    }

    /** Every type declared inside {@code type}, at any depth: records, enums, interfaces and builders. */
    private static List<Class<?>> nested(Class<?> type) {
        List<Class<?>> all = new ArrayList<>();
        for (Class<?> inner : type.getDeclaredClasses()) {
            all.add(inner);
            all.addAll(nested(inner));
        }
        return all;
    }
}
