package com.witnyx.cli.mcp;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.repo.RepositoryPaths;
import com.witnyx.core.sbom.Purl;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * {@code propose_not_affected} (spec §12.3 and §12.5; Plan 5 rulings 8 and 9). It adds one pending "not affected"
 * entry to .witnyx.yml at the top of the repository folder: never approvedBy or approvedOn, which only a person
 * fills in. The arguments are checked here, because the server validates no schema (ruling 3). The file is written
 * only when it is a regular file directly in the folder's real path, or missing; it is replaced atomically, and only
 * after {@link NotAffectedEditor} has loaded the new text with ConfigLoader.
 */
final class ProposeNotAffectedTool implements McpTool {

    static final String NAME = "propose_not_affected";

    /** The OpenVEX justifications, as config-v1.json and ConfigLoader list them. */
    static final List<String> JUSTIFICATIONS = List.of("component_not_present", "vulnerable_code_not_present",
            "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
            "inline_mitigations_already_exist");

    /** The one next action of every result: the entry waits for a person. */
    static final String REVIEW_ACTION = "Ask the user to review the new entry in .witnyx.yml. It counts only "
            + "after a person fills in approvedBy and approvedOn; until then the finding is pending human review and "
            + "still counts for failOn.";

    private static final List<String> ARGUMENTS =
            List.of("id", "component", "justification", "expires", "assessedBy", "note", "repoDir");
    private static final Set<String> APPROVAL = Set.of("approvedBy", "approvedOn");
    private static final String ARGUMENTS_HINT =
            "The arguments are id, component, justification, expires and assessedBy, and optionally note and repoDir.";
    private static final Pattern DATE = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    /** The start of a package URL, as config-v1.json's component pattern requires it. */
    private static final Pattern PURL = Pattern.compile("pkg:/*[A-Za-z0-9.+-]+/[^/\\s#?]");

    /** What the tool returns: the entry, that it was written, where, and the diff. */
    @JsonPropertyOrder({"entry", "written", "file", "diff", "nextActions"})
    record Proposal(Entry entry, boolean written, String file, String diff, List<String> nextActions) {
    }

    /** The entry as written; approvedBy and approvedOn are empty in the file and absent here. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({"id", "component", "justification", "note", "assessedBy", "expires"})
    record Entry(String id, String component, String justification, String note, String assessedBy, String expires) {

        static Entry of(NotAffectedEntry entry) {
            return new Entry(entry.id(), entry.component().canonical(), entry.justification(), entry.note(),
                    entry.assessedBy(), entry.expires().toString());
        }
    }

    private final McpContext context;
    /** One per tool; McpTools.all makes one tool per server, and a server serves one root. */
    private final ReentrantLock writing = new ReentrantLock();

    ProposeNotAffectedTool(McpContext context) {
        this.context = context;
    }

    @Override
    public McpSchema.Tool definition() {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("id", text("The vulnerability ID, for example a CVE ID. A finding matches it, or one of its "
                + "aliases, in any letter case."));
        properties.put("component", text("The package URL of the component, for example pkg:maven/org.example/lib. "
                + "Without a version it covers every version."));
        Map<String, Object> justification = text("Why the product is not affected, as an OpenVEX justification.");
        justification.put("enum", JUSTIFICATIONS);
        properties.put("justification", justification);
        properties.put("expires", text("When the assessment must be reviewed again: a date written YYYY-MM-DD, "
                + "after today and at most 12 months away."));
        properties.put("assessedBy", text("Who made the assessment: your own name, for example my-agent (agent)."));
        properties.put("note", text("Optional: a short reason a person can check."));
        properties.put("repoDir", text("Optional: the repository folder, inside the folder the server was started "
                + "for (default: that folder). A relative path is taken from that folder."));
        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("type", "object");
        schema.put("properties", properties);
        schema.put("required", List.of("id", "component", "justification", "expires", "assessedBy"));
        schema.put("additionalProperties", false);
        return McpSchema.Tool.builder(NAME, schema)
                .description("Add a pending \"not affected\" entry for one vulnerability and component to "
                        + ".witnyx.yml at the top of the repository, and return the entry and a unified diff. "
                        + "Ask the user before calling it. It never fills in approvedBy or approvedOn: the entry "
                        + "counts only after a person approves it, and until then the finding still counts for "
                        + "failOn. It keeps the file's comments and refuses a file it cannot change safely.")
                // It writes a file but only adds an entry, and it makes no network request.
                .annotations(McpSchema.ToolAnnotations.builder().readOnlyHint(false).destructiveHint(false)
                        .openWorldHint(false).build())
                .build();
    }

    private static Map<String, Object> text(String description) {
        Map<String, Object> property = new LinkedHashMap<>();
        property.put("type", "string");
        property.put("description", description);
        return property;
    }

    @Override
    public McpSchema.CallToolResult call(McpSyncServerExchange exchange, Map<String, Object> arguments) {
        try {
            return ToolResults.json(propose(arguments));
        } catch (WitnyxException e) {
            return ToolResults.error(e);
        }
    }

    private Proposal propose(Map<String, Object> arguments) {
        for (String key : arguments.keySet()) {
            if (APPROVAL.contains(key)) {
                throw invalid(NAME + " does not take " + key + ": only a person approves an entry.",
                        "Leave approval to the user. The entry is written with approvedBy and approvedOn empty, "
                                + "for a person to fill in.");
            }
            if (!ARGUMENTS.contains(key)) {
                throw invalid(NAME + " has no argument " + key + ".", ARGUMENTS_HINT);
            }
        }
        String id = required(arguments, "id");
        Purl component = component(required(arguments, "component"));
        String justification = justification(required(arguments, "justification"));
        LocalDate expires = expires(required(arguments, "expires"));
        String assessedBy = required(arguments, "assessedBy");
        String note = optional(arguments, "note");
        Path root = repository(optional(arguments, "repoDir"));

        NotAffectedEntry entry = new NotAffectedEntry(id, component, justification, note, assessedBy, null, null,
                expires);
        String entryYaml = NotAffectedEditor.yaml(entry);
        Path file = root.resolve(ConfigLoader.DEFAULT_FILE);
        String current;
        NotAffectedEditor.Edit edit;
        // The SDK runs tool handlers on a thread pool, so parallel calls overlap. One lock covers the read, the
        // duplicate check, the edit, the validation and the move, so no call replaces the file with a copy that
        // lacks another call's entry.
        writing.lock();
        try {
            current = readCurrent(root, file, entryYaml);
            edit = NotAffectedEditor.propose(current, entry);
            write(root, file, edit.newText(), entryYaml);
            // The reports checked against this folder used the old file; explain_finding must not return them.
            context.cache().forgetRepository(root);
        } finally {
            writing.unlock();
        }
        return new Proposal(Entry.of(entry), true, file.toString(),
                UnifiedDiff.of(current, edit.newText(), ConfigLoader.DEFAULT_FILE), List.of(REVIEW_ACTION));
    }

    private static String required(Map<String, Object> arguments, String name) {
        String value = optional(arguments, name);
        if (value == null) {
            throw invalid(name + " is required.", ARGUMENTS_HINT);
        }
        return value;
    }

    /** The argument as stripped text; null when it is absent, null or blank. */
    private static String optional(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return null;
        }
        if (!(value instanceof String text)) {
            throw invalid(name + " must be text.", ARGUMENTS_HINT);
        }
        return text.isBlank() ? null : text.strip();
    }

    private static Purl component(String text) {
        if (PURL.matcher(text).lookingAt()) {
            var purl = Purl.tryParse(text);
            if (purl.isPresent()) {
                return purl.get();
            }
        }
        throw invalid("component: '" + text + "' is not a package URL (pkg:type/namespace/name).",
                "Use the package URL of the affected component, for example pkg:maven/org.example/lib; without a "
                        + "version it covers every version.");
    }

    private static String justification(String text) {
        if (!JUSTIFICATIONS.contains(text)) {
            throw invalid("justification: '" + text + "' is not one of " + String.join(", ", JUSTIFICATIONS) + ".",
                    "Use one of the five OpenVEX justifications.");
        }
        return text;
    }

    /** A date written YYYY-MM-DD, after today and at most 12 months away; today is the server clock's date in UTC. */
    private LocalDate expires(String text) {
        String hint = "Use a date written YYYY-MM-DD, after today and at most 12 months away; a person reviews the "
                + "assessment again when it expires.";
        LocalDate date = null;
        if (DATE.matcher(text).matches()) {
            try {
                date = LocalDate.parse(text);
            } catch (DateTimeParseException e) {
                // reported below
            }
        }
        if (date == null) {
            throw invalid("expires: '" + text + "' is not a date (use YYYY-MM-DD).", hint);
        }
        LocalDate today = LocalDate.ofInstant(context.clock().instant(), ZoneOffset.UTC);
        if (!date.isAfter(today)) {
            throw invalid("expires must be after today (" + today + ").", hint);
        }
        LocalDate latest = today.plusMonths(12);
        if (date.isAfter(latest)) {
            throw invalid("expires must be at most 12 months away (" + latest + " at the latest).", hint);
        }
        return date;
    }

    /**
     * The repository folder: the server's root, or {@code repoDir} resolved by {@link ToolPaths} to a real path
     * inside that root (Plan 5 ruling 12), before anything is read or written.
     */
    private Path repository(String repoDir) {
        Path dir = repoDir == null ? context.repoDir() : ToolPaths.resolve(context.repoDir(), repoDir, "repoDir");
        if (!Files.isDirectory(dir)) {
            throw invalid("repoDir is not a directory: " + dir + ".",
                    "Pass the repository folder, or leave repoDir out to use the server's --repo-dir.");
        }
        return dir;
    }

    /**
     * The file's text, or null when there is none. Only a regular file directly in the repository's real path is
     * read, never through a link (Plan 4A's RepositoryPaths): the folder is a real path, and the file itself is not a
     * link, so its real path is inside the repository. It is opened without following links, read up to ConfigLoader's
     * cap, and decoded strictly as UTF-8, so the bytes that are written back are the owner's own.
     */
    private static String readCurrent(Path root, Path file, String entryYaml) {
        if (RepositoryPaths.firstLink(root, ConfigLoader.DEFAULT_FILE).isPresent()) {
            throw NotAffectedEditor.refusal(file + " is a symbolic link, so nothing was written.", entryYaml);
        }
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw NotAffectedEditor.refusal(file + " is not a regular file, so nothing was written.", entryYaml);
        }
        byte[] bytes;
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            bytes = in.readNBytes(NotAffectedEditor.MAX_BYTES + 1);
        } catch (IOException e) {
            throw NotAffectedEditor.refusal("Could not read " + file + ": " + e.getMessage() + ".", entryYaml);
        }
        if (bytes.length > NotAffectedEditor.MAX_BYTES) {
            throw NotAffectedEditor.refusal(file + " is larger than 256 KiB, so nothing was written.", entryYaml);
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw NotAffectedEditor.refusal(file + " is not UTF-8 text, so nothing was written.", entryYaml);
        }
    }

    /**
     * Writes {@code text} to a new temporary file next to {@code file} and moves it over {@code file} in one step. A
     * rename replaces whatever is at the path, a link included, and never writes through it. The temporary file
     * gets the old file's POSIX permissions, so the owner's settings stay.
     */
    private static void write(Path root, Path file, String text, String entryYaml) {
        Path temp = root.resolve(ConfigLoader.DEFAULT_FILE + "." + UUID.randomUUID() + ".tmp");
        try {
            Files.write(temp, text.getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
            if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                    && root.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(temp, Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS));
            }
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            throw NotAffectedEditor.refusal("Could not write " + file + ": " + e.getMessage()
                    + "; nothing was written.", entryYaml);
        } finally {
            try {
                Files.deleteIfExists(temp);
            } catch (IOException e) {
                // the move succeeded, or the write failed before the file existed
            }
        }
    }

    private static WitnyxException invalid(String message, String hint) {
        return new WitnyxException(ErrorCode.CONFIG, message, hint, false);
    }
}
