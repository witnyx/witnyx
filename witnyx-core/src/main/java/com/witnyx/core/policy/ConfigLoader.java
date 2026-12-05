package com.witnyx.core.policy;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.exc.InputCoercionException;
import com.fasterxml.jackson.core.exc.StreamReadException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import com.witnyx.core.Contacts;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.sbom.Purl;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads and validates .witnyx.yml (spec §8.3). Syntax and type errors name the line, and rule errors name
 * the field path (Plan 2B ruling 8). Every problem is {@link ErrorCode#CONFIG}. Unknown fields are errors, so a
 * misspelt {@code approvedby} cannot silently drop an approval.
 */
public final class ConfigLoader {

    static final int MAX_BYTES = 256 * 1024;
    /** The config file read from the root of --repo-dir when --config is not given. */
    public static final String DEFAULT_FILE = ".witnyx.yml";
    /** The five OpenVEX justifications an entry may give, as config-v1.json lists them. */
    public static final List<String> JUSTIFICATIONS = List.of("component_not_present", "vulnerable_code_not_present",
            "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
            "inline_mitigations_already_exist");

    private static final String HINT = "See " + DocsUrls.CONFIG + " for every field of .witnyx.yml.";
    private static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final Pattern DATE = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");

    // ACCEPT_FLOAT_AS_INT is on by default and would read "version: 1.5" as 1. FAIL_ON_TRAILING_TOKENS makes a
    // second YAML document after "---" an error instead of being ignored.
    private final ObjectMapper mapper = YAMLMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.ACCEPT_SINGLE_VALUE_AS_ARRAY)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT)
            .build();

    // The file's shape as written. Every value is optional here; validate() decides what is required.
    // These are classes with public fields, not records: Jackson builds a record through its constructor, so it
    // buffers the properties and reports an unknown one only at the end of the mapping, with that line instead of
    // the key's line. With fields, it reports the unknown key where it stands.
    static final class RawConfig {
        public Integer version;
        public List<String> failOn;
        public RawProduct product;
        public String securityTxtUrl;
        public List<RawEntry> notAffected;
    }

    static final class RawProduct {
        public String name;
        public String version;
        public String supportUntil;
    }

    static final class RawEntry {
        public String id;
        public String component;
        public String justification;
        public String note;
        public String assessedBy;
        public String approvedBy;
        public String approvedOn;
        public String expires;
    }

    /**
     * Whether a security.txt or SECURITY.md URL may be used: {@link #usesAllowedSchemeAndHost} (ruling 10), and
     * nothing in it but the address. The report names the URL as given, in every format and in an upload, so it may
     * carry no user name or password, no query and no fragment, any of which can hold a token. A public file needs
     * none of them. The loader, SecurityTxtClient and ReleaseCheck all apply this one rule.
     */
    public static boolean isAllowedSecurityTxtUrl(URI url) {
        return usesAllowedSchemeAndHost(url) && url.getRawUserInfo() == null && url.getRawQuery() == null
                && url.getRawFragment() == null;
    }

    /**
     * Ruling 10: an absolute https URL with a host, or plain http on a loopback host, for tests and local previews.
     * RFC 9116 requires HTTPS. What else the URL holds is not looked at here.
     */
    public static boolean usesAllowedSchemeAndHost(URI url) {
        if (url == null || !url.isAbsolute() || url.getHost() == null) {
            return false;
        }
        String scheme = url.getScheme().toLowerCase(Locale.ROOT);
        return scheme.equals("https")
                || (scheme.equals("http") && LOOPBACK.contains(url.getHost().toLowerCase(Locale.ROOT)));
    }

    /**
     * Reads the config file the operator named with --config. Messages name the file by the path given. The path is
     * the operator's own input, not repository content, so links are followed, including at the last step (opening
     * it without following a link would break a --config that names a link); the target must still be a regular
     * file, and at most {@link #MAX_BYTES} of it are read.
     */
    public WitnyxConfig load(Path file) {
        String name = file.toString();
        if (!Files.isRegularFile(file)) {
            throw new WitnyxException(ErrorCode.CONFIG,
                    (Files.exists(file) ? "Config file is not a regular file: " : "Config file not found: ") + name + ".",
                    "Check the path given to --config.", false);
        }
        return parse(read(file, name), name);
    }

    /**
     * Reads {@value #DEFAULT_FILE} at the root of a repository; {@link WitnyxConfig#EMPTY} when there is none.
     * The repository can come from a pull request, so the file is read only when its real path is a regular file
     * inside the repository's real path; a link that stays inside is fine. Anything else at that name is an error
     * rather than no config, so a committed link cannot read a file elsewhere on the build machine.
     */
    public WitnyxConfig loadFromRepository(Path repoDir) {
        Path file = repoDir.resolve(DEFAULT_FILE);
        String name = file.toString();
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return WitnyxConfig.EMPTY;
        }
        Path real;
        try {
            Path realRepo = repoDir.toRealPath();
            real = file.toRealPath();
            if (!real.startsWith(realRepo)) {
                throw notInRepository(name, "it is a link that leads outside the repository");
            }
        } catch (NoSuchFileException e) {
            throw notInRepository(name, "it is a link to a missing file");
        } catch (IOException e) {
            throw unreadable(name, e);
        }
        if (!Files.isRegularFile(real, LinkOption.NOFOLLOW_LINKS)) {
            throw notInRepository(name, "it is not a regular file");
        }
        // The real path has no links left in it; NOFOLLOW_LINKS refuses one put in its place since the check.
        WitnyxConfig config = parse(read(real, name, LinkOption.NOFOLLOW_LINKS), name);
        // Messages above name the full path; the report names the file the way the user knows it.
        return config.withSource(DEFAULT_FILE);
    }

    /**
     * At most {@link #MAX_BYTES} of a file as UTF-8, read through a stream: some files, such as those under Linux
     * /proc, report a size of 0 but hold far more, so the size the file system reports is not trusted.
     */
    private static String read(Path file, String name, OpenOption... options) {
        byte[] bytes;
        try (InputStream in = Files.newInputStream(file, options)) {
            bytes = in.readNBytes(MAX_BYTES + 1);
        } catch (IOException e) {
            throw unreadable(name, e);
        }
        if (bytes.length > MAX_BYTES) {
            throw new WitnyxException(ErrorCode.CONFIG, name + " is larger than 256 KiB.",
                    "A .witnyx.yml file is a few lines long; check that the path points to it.", false);
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static WitnyxException notInRepository(String name, String why) {
        return new WitnyxException(ErrorCode.CONFIG,
                name + " must be a regular file inside the repository; " + why + ".",
                "Commit .witnyx.yml as a regular file in the repository, or name a config file with --config.",
                false);
    }

    private static WitnyxException unreadable(String name, IOException e) {
        return new WitnyxException(ErrorCode.CONFIG, "Could not read " + name + ": " + e.getMessage() + ".",
                "Check that the config path points to a readable file.", false, e);
    }

    /** Parses config text; {@code sourceName} names it in messages. */
    public WitnyxConfig parse(String yaml, String sourceName) {
        String text = yaml == null ? "" : yaml;
        if (!text.isEmpty() && text.charAt(0) == 0xFEFF) {
            text = text.substring(1);
        }
        if (!hasContent(text)) {
            throw error(sourceName + ": version: 1 is required.");
        }
        RawConfig raw;
        try {
            raw = mapper.readValue(text, RawConfig.class);
        } catch (JsonProcessingException e) {
            throw new WitnyxException(ErrorCode.CONFIG, where(sourceName, e) + ": " + problem(e) + ".", HINT,
                    false, e);
        }
        if (raw == null) {
            throw error(sourceName + ": version: 1 is required.");
        }
        return validate(raw, sourceName);
    }

    private WitnyxConfig validate(RawConfig raw, String source) {
        if (raw.version == null) {
            throw error(source + ": version: 1 is required.");
        }
        if (raw.version != 1) {
            throw error(source + ": version must be 1, found " + raw.version + ".");
        }
        List<String> failOn = null;
        if (raw.failOn != null) {
            for (int i = 0; i < raw.failOn.size(); i++) {
                if (raw.failOn.get(i) == null || raw.failOn.get(i).isBlank()) {
                    throw error(source + ": failOn[" + i + "]: is empty.");
                }
            }
            FailOnRule.parse(raw.failOn, "failOn in " + source);
            failOn = raw.failOn;
        }
        ProductOverride product = raw.product == null ? null
                : new ProductOverride(blankToNull(raw.product.name), blankToNull(raw.product.version),
                        supportUntil(raw.product.supportUntil, source));
        URI securityTxtUrl = raw.securityTxtUrl == null ? null : securityTxtUrl(raw.securityTxtUrl.strip(), source);

        List<NotAffectedEntry> entries = new ArrayList<>();
        List<RawEntry> rawEntries = raw.notAffected == null ? List.of() : raw.notAffected;
        for (int i = 0; i < rawEntries.size(); i++) {
            NotAffectedEntry entry = entry(rawEntries.get(i), "notAffected[" + i + "]", source);
            for (int j = 0; j < entries.size(); j++) {
                if (sameTarget(entries.get(j), entry)) {
                    throw error(source + ": notAffected[" + i + "] repeats notAffected[" + j
                            + "] (same id and component).");
                }
            }
            entries.add(entry);
        }
        return new WitnyxConfig(failOn, product, securityTxtUrl, entries, source);
    }

    private static NotAffectedEntry entry(RawEntry raw, String path, String source) {
        if (raw == null) {
            throw error(source + ": " + path + ": is empty.");
        }
        String id = require(raw.id, path + ".id", source);
        String componentText = require(raw.component, path + ".component", source);
        Purl component = Purl.tryParse(componentText).orElseThrow(() -> error(source + ": " + path
                + ".component: '" + componentText + "' is not a package URL (pkg:type/namespace/name)."));
        String justification = require(raw.justification, path + ".justification", source);
        if (!JUSTIFICATIONS.contains(justification)) {
            throw error(source + ": " + path + ".justification: '" + justification + "' is not one of "
                    + String.join(", ", JUSTIFICATIONS) + ".");
        }
        LocalDate expires = date(require(raw.expires, path + ".expires", source), path + ".expires", source);

        String approvedBy = blankToNull(raw.approvedBy);
        String approvedOnText = blankToNull(raw.approvedOn);
        LocalDate approvedOn = null;
        if (approvedBy == null) {
            if (approvedOnText != null) {
                throw error(source + ": " + path + ".approvedOn: is set but approvedBy is empty; "
                        + "leave both empty until a person approves.");
            }
        } else {
            if (!Contacts.containsEmail(approvedBy)) {
                throw error(source + ": " + path + ".approvedBy: must contain the approver's email address, "
                        + "for example Jane Doe <jane@example.com>.");
            }
            if (approvedOnText == null) {
                throw error(source + ": " + path + ".approvedOn: is required when approvedBy is set.");
            }
            approvedOn = date(approvedOnText, path + ".approvedOn", source);
            if (!expires.isAfter(approvedOn)) {
                throw error(source + ": " + path + ".expires: must be after approvedOn (" + approvedOn + ").");
            }
            LocalDate latest = approvedOn.plusMonths(12);
            if (expires.isAfter(latest)) {
                throw error(source + ": " + path + ".expires: must be at most 12 months after approvedOn ("
                        + latest + " at the latest).");
            }
        }
        return new NotAffectedEntry(id, component, justification, blankToNull(raw.note),
                blankToNull(raw.assessedBy), approvedBy, approvedOn, expires);
    }

    private static boolean sameTarget(NotAffectedEntry a, NotAffectedEntry b) {
        return a.id().equalsIgnoreCase(b.id()) && a.component().canonical().equals(b.component().canonical());
    }

    /** {@code product.supportUntil}: a month or a day (Plan X6); blank means not set. */
    private static SupportUntil supportUntil(String value, String source) {
        String text = blankToNull(value);
        if (text == null) {
            return null;
        }
        return SupportUntil.parse(text).orElseThrow(() -> error(source + ": product.supportUntil: '" + text
                + "' is not a month or a day (" + SupportUntil.FORMAT + ")."));
    }

    private static URI securityTxtUrl(String value, String source) {
        try {
            URI uri = new URI(value);
            if (isAllowedSecurityTxtUrl(uri)) {
                return uri;
            }
            if (usesAllowedSchemeAndHost(uri)) {
                // The message never repeats the URL: what it holds besides the address may be a secret.
                throw error(source + ": securityTxtUrl: must not contain a user name, password, query or fragment "
                        + "(the URL is written into every report).");
            }
        } catch (URISyntaxException e) {
            // reported below
        }
        throw error(source + ": securityTxtUrl: must be an absolute https URL "
                + "(plain http only for localhost, 127.0.0.1 or [::1]).");
    }

    private static String require(String value, String path, String source) {
        String text = blankToNull(value);
        if (text == null) {
            throw error(source + ": " + path + ": is required.");
        }
        return text;
    }

    /**
     * A date written YYYY-MM-DD with a four-digit year. LocalDate.parse alone also takes a signed year of up to nine
     * digits, such as +999999999-01-15, and date arithmetic on that (plusMonths(12)) overflows.
     */
    private static LocalDate date(String value, String path, String source) {
        try {
            if (DATE.matcher(value).matches()) {
                return LocalDate.parse(value);
            }
        } catch (DateTimeParseException e) {
            // reported below
        }
        throw error(source + ": " + path + ": '" + value + "' is not a date (use YYYY-MM-DD).");
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    /** Whether the text holds anything besides blank lines, comments and document markers. */
    private static boolean hasContent(String yaml) {
        return yaml.lines()
                .map(String::strip)
                .anyMatch(line -> !line.isEmpty() && !line.startsWith("#") && !line.equals("---") && !line.equals("..."));
    }

    private static String where(String source, JsonProcessingException e) {
        JsonLocation location = e.getLocation();
        return location != null && location.getLineNr() > 0 ? source + ":" + location.getLineNr() : source;
    }

    private static String problem(JsonProcessingException e) {
        // A number too large for its field is a type error with a path, not broken YAML. Jackson reports it as an
        // InputCoercionException, which is a StreamReadException too, so this check comes first.
        if (e instanceof JsonMappingException mapping && e.getCause() instanceof InputCoercionException coercion) {
            return path(mapping) + ": expected " + describe(coercion.getTargetType()) + " (the value is out of range)";
        }
        // Jackson wraps a YAML syntax error (SnakeYAML's MarkedYAMLException, a StreamReadException) in a
        // JsonMappingException, so the cause is checked first; otherwise broken YAML would read as a field error.
        if (e.getCause() instanceof StreamReadException read) {
            return "not valid YAML (" + firstLine(read.getOriginalMessage()) + ")";
        }
        // FAIL_ON_TRAILING_TOKENS: anything after the first document, located where the second one starts.
        if (e instanceof MismatchedInputException trailing && trailing.getOriginalMessage() != null
                && trailing.getOriginalMessage().startsWith("Trailing token")) {
            return "a second YAML document starts here; keep one document in the file";
        }
        if (e instanceof UnrecognizedPropertyException unknown) {
            return path(unknown) + ": unknown field";
        }
        if (e instanceof MismatchedInputException mismatch && mismatch.getTargetType() != null) {
            return path(mismatch) + ": expected " + describe(mismatch.getTargetType());
        }
        if (e instanceof JsonMappingException mapping) {
            return path(mapping) + ": " + firstLine(mapping.getOriginalMessage());
        }
        return "not valid YAML (" + firstLine(e.getOriginalMessage()) + ")";
    }

    /** The field path Jackson was reading, e.g. "notAffected[0].approvedby". */
    private static String path(JsonMappingException e) {
        StringBuilder s = new StringBuilder();
        for (JsonMappingException.Reference reference : e.getPath()) {
            if (reference.getFieldName() != null) {
                if (!s.isEmpty()) {
                    s.append('.');
                }
                s.append(reference.getFieldName());
            } else if (reference.getIndex() >= 0) {
                s.append('[').append(reference.getIndex()).append(']');
            }
        }
        return s.isEmpty() ? "(top level)" : s.toString();
    }

    private static String describe(Class<?> type) {
        if (type == null) {
            return "a value";
        }
        if (type == Integer.class || type == int.class) {
            return "a whole number";
        }
        if (type == String.class) {
            return "text";
        }
        if (Collection.class.isAssignableFrom(type)) {
            return "a list";
        }
        return "a mapping of fields";
    }

    private static String firstLine(String message) {
        return message == null ? "unknown problem" : message.lines().findFirst().orElse("").strip();
    }

    private static WitnyxException error(String message) {
        return new WitnyxException(ErrorCode.CONFIG, message, HINT, false);
    }
}
