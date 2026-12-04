package com.witnyx.cli;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.TestResources;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Writes {@code docs/site/src/generated/} (Plan D, Task 3): a Markdown fragment for the root command and for every
 * command without subcommands, from {@link HelpJson#reference}; the field table of {@code .witnyx.yml}, from
 * config-v1.json; and byte-for-byte copies of the bundled schemas and of six golden reports. It lives in the test
 * sources because it needs the command model and the core test-jar, and must not ship in the JAR. Every long option
 * name in a description becomes a code span (ruling 12), because the site's smart punctuation would turn the dashes
 * of plain {@code --fail-on} into a dash character.
 */
final class DocsGenerator {

    static final String UPDATE_PROPERTY = "witnyx.docs.update";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** A long option name in a description: {@code --name}, without any {@code =value} (ruling 12). */
    private static final Pattern LONG_OPTION = Pattern.compile("(?<![\\w`-])--[a-z][a-z0-9-]*");

    /** The copied golden reports: the file under examples/ and its class-path resource in the core test-jar. */
    private static final Map<String, String> EXAMPLES = examples();

    private DocsGenerator() {
    }

    private static Map<String, String> examples() {
        Map<String, String> examples = new LinkedHashMap<>();
        examples.put("text-failing.txt", "/golden/text/failing.txt");
        examples.put("text-passing.txt", "/golden/text/passing.txt");
        examples.put("text-incomplete.txt", "/golden/text/incomplete.txt");
        examples.put("text-assessed.txt", "/golden/text/assessed.txt");
        examples.put("markdown-failing.md", "/golden/markdown/failing.md");
        examples.put("html-failing.html", "/golden/html/failing.html");
        examples.put("json-failing.json", "/golden/json/failing.json");
        examples.put("sarif-failing.sarif.json", "/golden/sarif/failing.sarif.json");
        examples.put("diff-text.txt", "/golden/diff/full.txt");
        examples.put("diff-markdown.md", "/golden/diff/full.md");
        examples.put("diff-json.json", "/golden/diff/full.json");
        return examples;
    }

    /** Every generated file: its path relative to the generated folder ('/' separators), and its content. */
    static Map<String, String> render() {
        Map<String, String> files = new TreeMap<>();
        commands(Main.commandLine(CliHarness.plain()), files);
        files.put("config-fields.md", configFields(Schemas.get("config")));
        for (String name : Schemas.NAMES) {
            files.put("schemas/" + name + "-v1.json", Schemas.get(name));
        }
        EXAMPLES.forEach((file, resource) -> files.put("examples/" + file, TestResources.text(resource)));
        return files;
    }

    /** Writes every file of {@link #render()} under {@code generatedDir} and deletes any other file there. */
    static void write(Path generatedDir) {
        Map<String, String> files = render();
        try {
            if (Files.isDirectory(generatedDir)) {
                List<Path> existing;
                try (Stream<Path> walk = Files.walk(generatedDir)) {
                    existing = walk.filter(Files::isRegularFile).toList();
                }
                for (Path file : existing) {
                    if (!files.containsKey(generatedDir.relativize(file).toString().replace('\\', '/'))) {
                        Files.delete(file);
                    }
                }
            }
            for (Map.Entry<String, String> file : files.entrySet()) {
                Path target = generatedDir.resolve(file.getKey());
                Files.createDirectories(target.getParent());
                Files.writeString(target, file.getValue(), StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A fragment for the root and for each command without subcommands (ruling 11), depth first. */
    private static void commands(CommandLine command, Map<String, String> files) {
        CommandSpec spec = command.getCommandSpec();
        List<CommandLine> subcommands = new ArrayList<>();
        for (Map.Entry<String, CommandLine> entry : spec.subcommands().entrySet()) {
            CommandSpec sub = entry.getValue().getCommandSpec();
            if (entry.getKey().equals(sub.name()) && !sub.usageMessage().hidden()) {
                subcommands.add(entry.getValue());
            }
        }
        if (spec.parent() == null || subcommands.isEmpty()) {
            files.put("commands/" + fileName(spec), fragment(spec));
        }
        for (CommandLine sub : subcommands) {
            commands(sub, files);
        }
    }

    /** {@code witnyx.md} for the root; otherwise the command's words after the root, joined by '-'. */
    private static String fileName(CommandSpec spec) {
        if (spec.parent() == null) {
            return spec.name() + ".md";
        }
        return spec.qualifiedName(" ").substring(spec.root().name().length() + 1).replace(' ', '-') + ".md";
    }

    /** Usage, arguments, options, subcommands and exit codes of one command, from its help-v1 reference. */
    private static String fragment(CommandSpec spec) {
        HelpJson.Reference reference = HelpJson.reference(spec);
        StringBuilder md = new StringBuilder();
        md.append("## Usage\n\n```text\n").append(reference.usage()).append("\n```\n");
        if (!reference.parameters().isEmpty()) {
            md.append("\n## Arguments\n\n");
            row(md, "Argument", "Required", "Default", "Description");
            md.append("|---|---|---|---|\n");
            for (HelpJson.ParameterEntry parameter : reference.parameters()) {
                row(md, code(parameter.label()), parameter.required() ? "yes" : "no",
                        parameter.defaultValue() == null ? "" : code(parameter.defaultValue()),
                        prose(parameter.description()));
            }
        }
        md.append("\n## Options\n\n");
        row(md, "Option", "Value", "Default", "Description");
        md.append("|---|---|---|---|\n");
        for (HelpJson.OptionEntry option : reference.options()) {
            Set<String> names = new LinkedHashSet<>(option.names());
            if (option.negatable()) {
                for (String name : option.names()) {
                    names.add(spec.negatableOptionTransformer().makeNegative(name, spec));
                }
            }
            String value = option.label() == null ? "" : code(option.label());
            if (option.repeatable()) {
                value = value + " (repeatable)";
            }
            row(md, String.join(", ", names.stream().map(DocsGenerator::code).toList()), value,
                    option.defaultValue() == null ? "" : code(option.defaultValue()), prose(option.description()));
        }
        if (!reference.subcommands().isEmpty()) {
            md.append("\n## Subcommands\n\n");
            row(md, "Command", "Description");
            md.append("|---|---|\n");
            for (HelpJson.SubcommandEntry subcommand : reference.subcommands()) {
                row(md, code(subcommand.name()), prose(subcommand.description()));
            }
        }
        md.append("\n## Exit codes\n\n");
        row(md, "Code", "Meaning");
        md.append("|---|---|\n");
        for (HelpJson.ExitCodeEntry exitCode : reference.exitCodes()) {
            row(md, String.valueOf(exitCode.code()), prose(exitCode.meaning()));
        }
        return md.toString();
    }

    /**
     * The field table of config-v1.json: each property in schema order, each followed by its nested properties
     * ({@code product.name}, {@code notAffected[].id}), following {@code $ref}s into {@code $defs}.
     */
    private static String configFields(String schemaText) {
        JsonNode schema;
        try {
            schema = MAPPER.readTree(schemaText);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("config-v1.json is not JSON", e);
        }
        StringBuilder md = new StringBuilder();
        row(md, "Field", "Type", "Description");
        md.append("|---|---|---|\n");
        fields(schema, schema, "", md);
        return md.toString();
    }

    private static void fields(JsonNode root, JsonNode object, String prefix, StringBuilder md) {
        Set<String> required = new LinkedHashSet<>();
        object.path("required").forEach(name -> required.add(name.asText()));
        for (Map.Entry<String, JsonNode> property : object.path("properties").properties()) {
            String field = prefix + property.getKey();
            JsonNode schema = property.getValue();
            row(md, code(field), type(root, schema), description(root, schema, required.contains(property.getKey())));
            for (JsonNode alternative : alternatives(root, schema)) {
                if (alternative.has("properties")) {
                    fields(root, alternative, field + ".", md);
                }
                if (alternative.has("items")) {
                    for (JsonNode item : alternatives(root, alternative.get("items"))) {
                        if (item.has("properties")) {
                            fields(root, item, field + "[].", md);
                        }
                    }
                }
            }
        }
    }

    /** The node behind a chain of {@code $ref}s to {@code #/$defs/...}. */
    private static JsonNode resolve(JsonNode root, JsonNode node) {
        JsonNode resolved = node;
        while (resolved.has("$ref")) {
            String ref = resolved.get("$ref").asText();
            if (!ref.startsWith("#/$defs/")) {
                throw new IllegalStateException("config-v1.json: unexpected $ref " + ref);
            }
            resolved = root.path("$defs").path(ref.substring("#/$defs/".length()));
            if (resolved.isMissingNode()) {
                throw new IllegalStateException("config-v1.json: no definition for " + ref);
            }
        }
        return resolved;
    }

    /** The schemas a value may match: the resolved node, or each resolved branch of its oneOf or anyOf. */
    private static List<JsonNode> alternatives(JsonNode root, JsonNode node) {
        JsonNode resolved = resolve(root, node);
        List<JsonNode> alternatives = new ArrayList<>();
        JsonNode branches = resolved.has("oneOf") ? resolved.get("oneOf") : resolved.get("anyOf");
        if (branches == null) {
            alternatives.add(resolved);
        } else {
            branches.forEach(branch -> alternatives.addAll(alternatives(root, branch)));
        }
        return alternatives;
    }

    /** The JSON types a value may have, such as "string, array of string or null"; "null" comes last. */
    private static String type(JsonNode root, JsonNode node) {
        Set<String> types = new LinkedHashSet<>();
        for (JsonNode alternative : alternatives(root, node)) {
            List<String> names = new ArrayList<>();
            JsonNode type = alternative.get("type");
            if (type != null && type.isArray()) {
                type.forEach(name -> names.add(name.asText()));
            } else if (type != null) {
                names.add(type.asText());
            } else if (alternative.has("enum") || alternative.has("const")) {
                JsonNode values = alternative.has("enum") ? alternative.get("enum") : alternative.get("const");
                (values.isArray() ? values : MAPPER.createArrayNode().add(values))
                        .forEach(value -> names.add(jsonType(value)));
            }
            for (String name : names) {
                types.add(name.equals("array") && alternative.has("items")
                        ? "array of " + type(root, alternative.get("items")) : name);
            }
        }
        boolean nullable = types.remove("null");
        List<String> ordered = new ArrayList<>(types);
        if (nullable) {
            ordered.add("null");
        }
        if (ordered.size() <= 1) {
            return String.join("", ordered);
        }
        return String.join(", ", ordered.subList(0, ordered.size() - 1)) + " or " + ordered.getLast();
    }

    private static String jsonType(JsonNode value) {
        if (value.isTextual()) {
            return "string";
        }
        if (value.isIntegralNumber()) {
            return "integer";
        }
        if (value.isNumber()) {
            return "number";
        }
        if (value.isBoolean()) {
            return "boolean";
        }
        return value.isNull() ? "null" : value.getNodeType().name().toLowerCase(Locale.ROOT);
    }

    /** "Required." when it is, the field's description (or its definition's), and the values of an enum. */
    private static String description(JsonNode root, JsonNode node, boolean required) {
        JsonNode resolved = resolve(root, node);
        String text = node.path("description").asText(resolved.path("description").asText(""));
        List<String> parts = new ArrayList<>();
        if (required) {
            parts.add("Required.");
        }
        if (!text.isEmpty()) {
            parts.add(prose(text));
        }
        if (resolved.has("enum")) {
            List<String> values = new ArrayList<>();
            resolved.get("enum").forEach(value -> values.add(code(value.asText())));
            parts.add("One of " + String.join(", ", values) + ".");
        }
        return String.join(" ", parts);
    }

    private static void row(StringBuilder md, String... cells) {
        md.append("| ").append(String.join(" | ", cells)).append(" |\n");
    }

    /**
     * Text for a table cell: a backslash before each character Markdown reads as markup ({@code \ ` * _ [ ] |}),
     * and the entities for {@code < > &}, so the text shows as written.
     */
    static String cell(String text) {
        StringBuilder escaped = new StringBuilder();
        for (char c : text.toCharArray()) {
            switch (c) {
                case '\\', '`', '*', '_', '[', ']', '|' -> escaped.append('\\').append(c);
                case '<' -> escaped.append("&lt;");
                case '>' -> escaped.append("&gt;");
                case '&' -> escaped.append("&amp;");
                case '\n', '\r' -> throw new IllegalArgumentException("a table cell holds one line: " + text);
                default -> escaped.append(c);
            }
        }
        return escaped.toString();
    }

    /**
     * A description for a table cell. Each long option name becomes a code span (ruling 12); a code span already in
     * the text stays as it is, with its pipes escaped; the rest is escaped as {@link #cell} escapes it. A backtick
     * run without a closing run of the same length is plain text.
     */
    static String prose(String text) {
        if (text.indexOf('\n') >= 0 || text.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("a table cell holds one line: " + text);
        }
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < text.length()) {
            int open = text.indexOf('`', i);
            if (open < 0) {
                options(text, i, text.length(), out);
                break;
            }
            options(text, i, open, out);
            int run = open;
            while (run < text.length() && text.charAt(run) == '`') {
                run++;
            }
            int close = closingRun(text, run, run - open);
            if (close < 0) {
                out.append(cell(text.substring(open, run)));
                i = run;
            } else {
                out.append(text, open, run).append(text.substring(run, close).replace("|", "\\|"))
                        .append(text, open, run);
                i = close + (run - open);
            }
        }
        return out.toString();
    }

    /** {@code text} from {@code start} to {@code end}, escaped, with each long option name in a code span. */
    private static void options(String text, int start, int end, StringBuilder out) {
        Matcher option = LONG_OPTION.matcher(text).region(start, end).useTransparentBounds(true);
        int last = start;
        while (option.find()) {
            out.append(cell(text.substring(last, option.start()))).append(code(option.group()));
            last = option.end();
        }
        out.append(cell(text.substring(last, end)));
    }

    /** Where the next run of exactly {@code length} backticks at or after {@code from} starts, or -1. */
    private static int closingRun(String text, int from, int length) {
        int i = from;
        while (i < text.length()) {
            if (text.charAt(i) != '`') {
                i++;
                continue;
            }
            int run = i;
            while (run < text.length() && text.charAt(run) == '`') {
                run++;
            }
            if (run - i == length) {
                return i;
            }
            i = run;
        }
        return -1;
    }

    /** An option name or value in a code span, where only the pipe needs escaping in a table. */
    static String code(String text) {
        if (text.indexOf('`') >= 0 || text.indexOf('\n') >= 0 || text.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("a code span cannot hold a backtick or a line break: " + text);
        }
        return "`" + text.replace("|", "\\|") + "`";
    }
}
