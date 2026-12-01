package com.witnyx.cli.upload;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomLoader;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.witnyx.cli.upload.UploadFailure.Reason;

/**
 * Reads and checks everything an upload sends, before anything leaves the machine (Plan U ruling 9, steps 2 to 7).
 * The checks are the service's own, so an upload the CLI lets through is not refused for a reason the CLI could have
 * seen. Messages here are fixed text plus values; the values are raw, and the command prints them through
 * {@code TerminalText.safe}. A message never holds the key.
 */
public final class UploadInputs {

    /** The variable the key is read from (Plan U ruling 5). */
    public static final String KEY_VARIABLE = "WITNYX_API_KEY";

    private static final int KEY_MAX = 256;
    private static final int SHOWN = 40;
    private static final String ERROR_SCHEMA = "https://witnyx.dev/schemas/error/v1.json";
    private static final String MIB_50 = "50 MiB";
    private static final String MIB_8 = "8 MiB";

    // The same strictness as the service's report check: a duplicate member or anything after the root value is an
    // error, not something Jackson quietly resolves.
    private static final ObjectMapper STRICT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private UploadInputs() {
    }

    /**
     * The key, environment, event and commit, checked in the order of ruling 9: the key first, so that with no key
     * nothing else is reported, then {@code --env}, then {@code --event}, then the commit.
     *
     * <p>{@code event} is the option's value with its default already applied by the command; null is refused. A
     * {@code commitOption} that is not a commit adds a note and gives no commit, and the variables are not tried:
     * the person chose that value, and another one would be a surprise. Without {@code commitOption}, the variables
     * are searched ({@link CommitVariables}).
     *
     * @throws UploadException with reason {@code NO_KEY} or {@code BAD_INPUT}
     */
    public static UploadTarget target(Map<String, String> variables, String environment, String event,
                                      String commitOption, List<String> notes) {
        String key = key(variables);
        if (environment == null) {
            throw badInput("--env is required", "Pass the name of the environment, for example --env production.");
        }
        if (!UploadRules.ENVIRONMENT.matcher(environment).matches()) {
            throw badInput("--env \"" + shown(environment) + "\" is not an environment name",
                    "Use lower-case letters, digits and hyphens, starting with a letter or a digit, up to 32 "
                            + "characters, for example production.");
        }
        if (event == null) {
            throw badInput("--event is required", "Use --event deploy or --event release.");
        }
        if (!UploadRules.EVENTS.contains(event)) {
            throw badInput("--event \"" + shown(event) + "\" is not deploy or release",
                    "Use --event deploy or --event release, in lower case.");
        }
        if (commitOption != null) {
            String commit = CommitVariables.clean(commitOption);
            if (UploadRules.COMMIT.matcher(commit).matches()) {
                return new UploadTarget(key, environment, event, commit, "--commit");
            }
            notes.add("--commit is not a commit (7 to 64 hexadecimal characters), so the upload goes without one.");
            return new UploadTarget(key, environment, event, null, null);
        }
        Optional<CommitVariables.Found> found = CommitVariables.find(variables, notes);
        return found.map(f -> new UploadTarget(key, environment, event, f.commit(), f.variable()))
                .orElseGet(() -> new UploadTarget(key, environment, event, null, null));
    }

    private static String key(Map<String, String> variables) {
        String value = variables.get(KEY_VARIABLE);
        String key = value == null ? "" : value.strip();
        if (key.isEmpty()) {
            throw new UploadException(failure(Reason.NO_KEY, ErrorCode.CONFIG, KEY_VARIABLE + " is not set",
                    "Set " + KEY_VARIABLE + " to your Witnyx key. Nothing is sent without one."));
        }
        // The service decides what a valid key is, so only the characters an Authorization header can carry are
        // checked here (Plan U ruling 5). The message is fixed: it must never hold the key.
        if (key.length() > KEY_MAX || !key.chars().allMatch(c -> c >= '!' && c <= '~')) {
            throw new UploadException(failure(Reason.BAD_INPUT, ErrorCode.CONFIG, KEY_VARIABLE + " is not a key",
                    "A key is 1 to 256 printable ASCII characters with no space. Copy it again from the service."));
        }
        return key;
    }

    /**
     * Reads, checks and parses the SBOM, then reads the report. The SBOM is parsed by the core's {@link SbomLoader},
     * which is the parser the service uses, so an SBOM it refuses is one the service would refuse.
     *
     * <p>{@code sbom} null means {@code --sbom} was not given; {@code report} null means {@code --report} was not
     * given. A report problem is never a failure: it adds one note and sets {@code reportLeftOut}, and the SBOM goes
     * up without the report (ruling 9, step 7).
     *
     * @throws UploadException with reason {@code SBOM}
     */
    public static UploadPayload payload(Path sbom, Path report, List<String> notes) {
        if (sbom == null) {
            throw sbomFailure(ErrorCode.CONFIG, "--sbom is required",
                    "Pass the SBOM file, for example --sbom bom.json.");
        }
        String path = sbom.toString();
        byte[] bytes = readFile(sbom, path, UploadRules.SBOM_CAP, MIB_50);
        Sbom parsed;
        try {
            parsed = new SbomLoader().load(bytes, path);
        } catch (WitnyxException e) {
            throw new UploadException(UploadFailure.local(Reason.SBOM, e));
        }
        String sha256 = parsed.sha256();
        if (report == null) {
            return new UploadPayload(path, bytes, sha256, parsed.format().id(), parsed.components().size(),
                    null, null, null, null);
        }
        String reportPath = report.toString();
        String problem = null;
        byte[] reportBytes = null;
        try {
            reportBytes = readReport(report, reportPath);
            problem = reportProblem(reportBytes, sha256);
        } catch (ReportProblem e) {
            problem = e.getMessage();
        } catch (RuntimeException e) {
            problem = "could not be read";
        }
        if (problem != null) {
            String leftOut = reportPath + " " + problem;
            notes.add("The report was left out of the upload: " + leftOut + ". The SBOM is uploaded without it.");
            return new UploadPayload(path, bytes, sha256, parsed.format().id(), parsed.components().size(),
                    reportPath, null, null, leftOut);
        }
        return new UploadPayload(path, bytes, sha256, parsed.format().id(), parsed.components().size(),
                reportPath, reportBytes, sha256Hex(reportBytes), null);
    }

    /** A regular file (links followed), read once, at most cap + 1 bytes: more than {@code cap} is refused. */
    private static byte[] readFile(Path file, String path, int cap, String capText) {
        BasicFileAttributes attributes;
        try {
            attributes = Files.readAttributes(file, BasicFileAttributes.class);
        } catch (NoSuchFileException e) {
            throw sbomFailure(ErrorCode.SBOM_NOT_FOUND, "SBOM file not found: " + path, SbomLoader.GENERATE_HINT);
        } catch (IOException e) {
            throw unreadableSbom(path, e);
        }
        if (!attributes.isRegularFile()) {
            throw sbomFailure(ErrorCode.CONFIG, path + " is not a regular file",
                    "Pass the SBOM's path, not a folder or a pipe.");
        }
        byte[] bytes;
        try (InputStream in = Files.newInputStream(file)) {
            bytes = in.readNBytes(cap + 1);
        } catch (IOException e) {
            throw unreadableSbom(path, e);
        }
        if (bytes.length > cap) {
            throw sbomFailure(ErrorCode.CONFIG, path + " is larger than the service's cap of " + capText,
                    "The service refuses a larger SBOM. Generate one with fewer components.");
        }
        return bytes;
    }

    private static byte[] readReport(Path file, String path) throws ReportProblem {
        BasicFileAttributes attributes;
        try {
            attributes = Files.readAttributes(file, BasicFileAttributes.class);
        } catch (NoSuchFileException e) {
            throw new ReportProblem("was not found");
        } catch (IOException e) {
            throw new ReportProblem("could not be read");
        }
        if (!attributes.isRegularFile()) {
            throw new ReportProblem("is not a regular file");
        }
        try (InputStream in = Files.newInputStream(file)) {
            byte[] bytes = in.readNBytes(UploadRules.REPORT_CAP + 1);
            if (bytes.length > UploadRules.REPORT_CAP) {
                throw new ReportProblem("is larger than the service's cap of " + MIB_8);
            }
            return bytes;
        } catch (IOException e) {
            throw new ReportProblem("could not be read");
        }
    }

    /** Why the service would refuse this report, as a short phrase, or null when it would accept it. */
    private static String reportProblem(byte[] bytes, String sbomSha256) {
        // UTF-16 and UTF-32 are refused before parsing, as the service does: Jackson would detect and read them.
        if (bytes.length > 0 && ((bytes[0] & 0xFF) == 0xFE || (bytes[0] & 0xFF) == 0xFF)) {
            return "is not UTF-8 JSON";
        }
        for (int i = 0; i < Math.min(4, bytes.length); i++) {
            if (bytes[i] == 0) {
                return "is not UTF-8 JSON";
            }
        }
        JsonNode root;
        try {
            root = STRICT.readTree(bytes);
        } catch (IOException e) {
            return parseProblem(e);
        }
        if (root == null || root.isMissingNode()) {
            return "is not valid JSON";
        }
        if (!root.isObject()) {
            return "is not a JSON object";
        }
        JsonNode schema = root.get("schema");
        if (schema == null || !schema.isTextual()) {
            return "has no schema member that is a string";
        }
        if (ERROR_SCHEMA.equals(schema.textValue())) {
            return "is the error document of a check that could not run";
        }
        if (!UploadRules.REPORT_SCHEMA.equals(schema.textValue())) {
            return "is not a report v1: its schema is not " + UploadRules.REPORT_SCHEMA;
        }
        JsonNode toolName = root.path("tool").path("name");
        if (!toolName.isTextual() || !"witnyx".equals(toolName.textValue())) {
            return "was not written by witnyx: tool.name is not \"witnyx\"";
        }
        JsonNode reportSha = root.path("sbom").path("sha256");
        if (!reportSha.isTextual()) {
            return "has no sbom.sha256 member that is a string";
        }
        if (!sbomSha256.equals(reportSha.textValue())) {
            return "was written for a different SBOM: its sbom.sha256 differs";
        }
        return null;
    }

    /** Tells a duplicate member and trailing content from other parse errors. Fixed text: the message is not used. */
    private static String parseProblem(IOException e) {
        String message = e instanceof JsonProcessingException json ? json.getOriginalMessage() : null;
        if (message != null && message.startsWith("Duplicate field")) {
            return "has a member twice";
        }
        if (message != null && message.startsWith("Trailing token")) {
            return "has content after the JSON document";
        }
        return "is not valid JSON";
    }

    /** Thrown inside this class to carry a report's problem phrase to the one place that records it. */
    private static final class ReportProblem extends Exception {
        ReportProblem(String phrase) {
            super(phrase, null, false, false);
        }
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available", e);
        }
    }

    /** At most the first 40 characters of an outside value, for a message; the command prints it through safe(). */
    private static String shown(String value) {
        int count = value.codePointCount(0, value.length());
        if (count <= SHOWN) {
            return value;
        }
        return value.substring(0, value.offsetByCodePoints(0, SHOWN)) + "...";
    }

    private static UploadException badInput(String message, String hint) {
        return new UploadException(failure(Reason.BAD_INPUT, ErrorCode.CONFIG, message, hint));
    }

    private static UploadException sbomFailure(ErrorCode code, String message, String hint) {
        return new UploadException(failure(Reason.SBOM, code, message, hint));
    }

    private static UploadException unreadableSbom(String path, IOException e) {
        return sbomFailure(ErrorCode.SBOM_PARSE, "Could not read " + path + ": " + e.getMessage(),
                "Check that the path points to a readable SBOM file.");
    }

    private static UploadFailure failure(Reason reason, ErrorCode code, String message, String hint) {
        return new UploadFailure(reason, code, message, hint, false, null, null, null);
    }
}
