package com.witnyx.core.testing;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersionDetector;
import com.networknt.schema.ValidationMessage;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Validates JSON against a JSON Schema on the class path, offline (Plan 3A rulings 18 and 19). The draft is read
 * from the schema's own {@code $schema}. The validator knows the draft-04 and 2020-12 meta-schemas without
 * fetching them, and the schemas used here reference only their own definitions, so nothing is downloaded.
 */
public final class SchemaAssert {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Map<String, JsonSchema> SCHEMAS = new ConcurrentHashMap<>();

    private SchemaAssert() {
    }

    /** Fails, listing every validation message, unless {@code json} matches the schema. */
    public static void assertValid(String schemaResource, String json) {
        List<String> problems = problems(schemaResource, json);
        if (!problems.isEmpty()) {
            throw new AssertionError("JSON does not match " + schemaResource + ":\n  " + String.join("\n  ", problems));
        }
    }

    /** Every validation message, sorted; empty when {@code json} matches the schema. */
    public static List<String> problems(String schemaResource, String json) {
        JsonNode node;
        try {
            node = MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new AssertionError("The text is not JSON: " + e.getOriginalMessage(), e);
        }
        return problems(schemaResource, node);
    }

    /** As {@link #problems(String, String)}, for a document already parsed (for example from YAML). */
    public static List<String> problems(String schemaResource, JsonNode json) {
        return SCHEMAS.computeIfAbsent(schemaResource, SchemaAssert::load).validate(json).stream()
                .map(ValidationMessage::getMessage)
                .sorted()
                .toList();
    }

    private static JsonSchema load(String resource) {
        try (InputStream in = SchemaAssert.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("No schema on the class path at " + resource + ".");
            }
            JsonNode schema = MAPPER.readTree(in);
            return JsonSchemaFactory.getInstance(SpecVersionDetector.detect(schema)).getSchema(schema);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the schema " + resource, e);
        }
    }
}
