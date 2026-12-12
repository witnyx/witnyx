package com.witnyx.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectWriter;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static com.witnyx.core.report.TerminalText.safe;

/**
 * Writes the report as SARIF 2.1.0 (spec §10.2; Plan 3A ruling 13), for GitHub code scanning and other SARIF
 * viewers. There is one rule per finding kind and one result per finding the report lists. Message and property
 * strings are outside text and pass through {@link TerminalText#safe}; URIs are percent-encoded and built from the
 * path string alone, so the output never depends on the file system or the operating system. Every relative location
 * starts from one base, {@link #BASE}, the folder the check ran in (issue #8). The legal texts go with SARIF too: the
 * regulatory note (spec §7.1, §13.2) and the EU legal minimum footnote (Plan 2B).
 */
public final class SarifReportWriter {

    public static final String SARIF_SCHEMA =
            "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
    /**
     * The URI base id of every relative location: the folder the check ran in, which the SBOM path is relative to
     * and, with --repo-dir in front, every file of the repository (issue #8). SARIF 2.1.0 section 3.4.4 asks a
     * relative URI to name its base. The name is the one GitHub's SARIF examples use; code scanning reads a relative
     * location from the repository root whatever its base. The run declares the base without its absolute URI, which
     * would name the user's folders and differ from machine to machine (section 3.14.14, NOTE 1).
     */
    static final String BASE = "%SRCROOT%";
    private static final String BASE_DESCRIPTION = "The folder witnyx check ran in. The SBOM's location and the "
            + "repository files' locations are relative to it; the GitHub Action runs in the repository root.";
    /** The key of the one partial fingerprint each result carries. */
    static final String FINGERPRINT = "witnyx/v1";
    /** A Windows drive letter at the start of a path whose backslashes are already slashes, e.g. "C:/". */
    private static final Pattern DRIVE = Pattern.compile("[A-Za-z]:/");

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final ObjectWriter WRITER = MAPPER.writer(new DefaultPrettyPrinter()
            .withObjectIndenter(new DefaultIndenter("  ", "\n"))
            .withArrayIndenter(new DefaultIndenter("  ", "\n")));

    public String write(Report report) {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("$schema", SARIF_SCHEMA);
        root.put("version", "2.1.0");
        ObjectNode run = root.putArray("runs").addObject();

        ObjectNode driver = run.putObject("tool").putObject("driver");
        driver.put("name", "Witnyx");
        driver.put("version", safe(report.tool().version()));
        driver.put("informationUri", "https://witnyx.dev");
        ArrayNode rules = driver.putArray("rules");
        for (FindingKind kind : FindingKind.values()) {
            rules.add(rule(kind));
        }

        ObjectNode invocation = run.putArray("invocations").addObject();
        invocation.put("executionSuccessful", true);
        if (!report.result().complete()) {
            // A SARIF file with few results would read as a clean run; say that the check is incomplete.
            String text = ReportHeadline.of(report).stream()
                    .filter(h -> h.kind() == ReportHeadline.Kind.INCOMPLETE)
                    .map(ReportHeadline::text)
                    .findFirst()
                    .orElse("a required data source was not checked");
            ObjectNode notification = invocation.putArray("toolExecutionNotifications").addObject();
            notification.put("level", "warning");
            notification.putObject("message").put("text", safe(escapeLinks("Incomplete: " + text)));
        }

        run.putObject("originalUriBaseIds").putObject(BASE).putObject("description").put("text", BASE_DESCRIPTION);

        ArrayNode results = run.putArray("results");
        String sbomPath = report.sbom() == null ? null : report.sbom().path();
        RegulatoryNote note = report.regulatoryNote();
        for (Finding finding : report.findings()) {
            results.add(result(finding, sbomPath, report.repoDir(), note));
        }
        if (note != null) {
            // Every report with an exploited finding carries the note (spec §7.1, §13.2), SARIF included.
            ObjectNode regulatoryNote = run.putObject("properties").putObject("regulatoryNote");
            regulatoryNote.put("text", safe(note.text()));
            regulatoryNote.put("relayVerbatim", note.relayVerbatim());
            regulatoryNote.put("notLegalAdvice", note.notLegalAdvice());
        }
        try {
            return WRITER.writeValueAsString(root) + "\n";
        } catch (JsonProcessingException e) {
            throw new WitnyxException(ErrorCode.INTERNAL, "Could not write the SARIF report: " + e.getMessage(),
                    null, false, e);
        }
    }

    private static ObjectNode rule(FindingKind kind) {
        ObjectNode rule = MAPPER.createObjectNode();
        rule.put("id", kind.id());
        rule.put("name", switch (kind) {
            case EXPLOITED -> "ActivelyExploited";
            case EOL -> "EndOfLife";
            case QUALITY -> "SbomQuality";
            case DISCLOSURE -> "Disclosure";
            case VULNERABILITY -> "KnownVulnerability";
        });
        rule.putObject("shortDescription").put("text", switch (kind) {
            case EXPLOITED -> "Actively exploited vulnerability in a shipped component";
            case EOL -> "Component past its end of life, or ending soon or before the support period";
            case QUALITY -> "SBOM quality gap (EU legal minimum or completeness)";
            case DISCLOSURE -> "Vulnerability disclosure readiness gap (SECURITY.md or security.txt)";
            case VULNERABILITY -> "Other known vulnerability in a shipped component";
        });
        rule.put("helpUri", DocsUrls.finding(kind));
        rule.putObject("defaultConfiguration").put("level", kind == FindingKind.EXPLOITED ? "error" : "warning");
        return rule;
    }

    /**
     * @param repoDir the folder fix.files are relative to, or null
     * @param note    the report's regulatory note, or null; an exploited result's message ends with its text
     */
    private static ObjectNode result(Finding f, String sbomPath, String repoDir, RegulatoryNote note) {
        ObjectNode result = MAPPER.createObjectNode();
        result.put("ruleId", f.kind().id());
        result.put("ruleIndex", f.kind().ordinal());
        result.put("level", level(f.severity()));
        String text = note != null && f.kind() == FindingKind.EXPLOITED
                ? message(f) + " " + note.text()
                : message(f);
        result.putObject("message").put("text", safe(escapeLinks(text)));

        // Every path relative to the folder the check ran in: the files with --repo-dir in front (issue #8).
        List<String> paths = new ArrayList<>();
        if (f.fix() != null && !"add-file".equals(f.fix().action())) {
            // A file the fix would create does not exist yet, so it cannot be a location.
            f.fix().files().forEach(file -> paths.add(inRepository(repoDir, file)));
        }
        if (sbomPath != null) {
            paths.add(sbomPath);
        }
        List<String> uris = new ArrayList<>();
        for (String path : paths) {
            String uri = artifactUri(path);
            if (!uris.contains(uri)) {
                uris.add(uri);
            }
        }
        if (!uris.isEmpty()) {
            result.putArray("locations").add(location(uris.getFirst()));
            if (uris.size() > 1) {
                ArrayNode related = result.putArray("relatedLocations");
                for (int i = 1; i < uris.size(); i++) {
                    related.add(location(uris.get(i)).put("id", i));
                }
            }
        }

        String purl = f.component() == null ? null : f.component().purl();
        // With the version: one package at two versions is two alerts, so an assessment of one cannot hide the other.
        result.putObject("partialFingerprints")
                .put(FINGERPRINT, sha256(f.kind().id() + "|" + f.id() + "|" + (purl == null ? "" : purl)));

        if (f.status() == FindingStatus.NOT_AFFECTED) {
            ObjectNode suppression = result.putArray("suppressions").addObject();
            suppression.put("kind", "external");
            suppression.put("status", "accepted");
            String justification = justification(f);
            if (justification != null) {
                suppression.put("justification", safe(justification));
            }
        } else if (f.status() == FindingStatus.PENDING_REVIEW) {
            ObjectNode suppression = result.putArray("suppressions").addObject();
            suppression.put("kind", "external");
            suppression.put("status", "underReview");
        }

        ObjectNode properties = result.putObject("properties");
        properties.put("severity", f.severity().id());
        properties.put("status", f.status().id());
        if (purl != null) {
            properties.put("purl", safe(purl));
        }
        return result;
    }

    /** Critical and high are errors, medium is a warning, the rest are notes (ruling 13). */
    static String level(Severity severity) {
        return switch (severity) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            case LOW, INFO, UNKNOWN -> "note";
        };
    }

    /** One plain sentence per finding; the caller makes it safe. */
    private static String message(Finding f) {
        String subject = subject(f);
        Map<String, Object> d = f.details();
        String text = switch (f.kind()) {
            case EXPLOITED -> f.id() + " in " + subject + " is actively exploited (listed in CISA KEV).";
            case VULNERABILITY -> ReportFindings.isMalicious(f)
                    ? f.id() + " in " + subject + " is a known malicious package (OpenSSF malicious-packages)."
                    : f.id() + " (" + f.severity().id() + ") in " + subject + ".";
            case EOL -> {
                String what = d.containsKey("product") && d.containsKey("cycle")
                        ? d.get("product") + " " + d.get("cycle") + " (" + subject + ")"
                        : subject;
                Object date = d.get("eolFrom");
                if (f.severity() == Severity.INFO) {
                    // Plan X6: a cycle that ends before the declared support period says so, with the declared end.
                    Object until = d.get(ReportFindings.BEFORE_SUPPORT_PERIOD_END);
                    yield what + " reaches end of life" + (date == null ? " soon" : " on " + date)
                            + (until == null ? "." : ", before the support period ends (" + until + ").");
                }
                yield what + (date == null ? " is past end of life." : " reached end of life on " + date + ".");
            }
            // The footnote goes with every EU legal minimum result (Plan 2B), in SARIF too.
            case QUALITY -> d.containsKey("reason")
                    ? "EU legal minimum not met: " + d.get("reason") + " " + QualityResult.LEGAL_NOTE
                    : d.containsKey("field")
                            ? "SBOM completeness: " + d.get("field") + " filled in " + d.get("filled") + " of "
                                    + d.get("expected") + " places."
                            : "SBOM quality: " + f.id() + ".";
            case DISCLOSURE -> {
                String file = f.id().endsWith("security-md") ? "SECURITY.md"
                        : f.id().endsWith("security-txt") ? "security.txt" : f.id();
                String status = d.containsKey("status") ? " " + d.get("status") : "";
                Object problems = d.get("problems");
                yield file + status + "." + (problems instanceof List<?> list && !list.isEmpty()
                        ? " Problems: " + String.join("; ", list.stream().map(String::valueOf).toList()) + "."
                        : "");
            }
        };
        if (f.fix() != null && "upgrade".equals(f.fix().action()) && f.fix().to() != null) {
            text += " Upgrade to " + f.fix().to() + ".";
        }
        return text;
    }

    private static String subject(Finding f) {
        ComponentRef c = f.component();
        if (c == null) {
            return "a component";
        }
        String name = c.name() != null ? c.name() : c.purl() != null ? c.purl() : "a component";
        return c.version() == null ? name : name + " " + c.version();
    }

    private static String justification(Finding f) {
        return f.details().get("assessment") instanceof Map<?, ?> assessment
                && assessment.get("justification") != null
                ? String.valueOf(assessment.get("justification"))
                : null;
    }

    /** A location at the first line of {@code uri}; a relative URI names {@link #BASE}, an absolute one no base. */
    private static ObjectNode location(String uri) {
        ObjectNode location = MAPPER.createObjectNode();
        ObjectNode physical = location.putObject("physicalLocation");
        ObjectNode artifact = physical.putObject("artifactLocation").put("uri", uri);
        // artifactUri's fallback leaves an absolute path without the file scheme: that names no base either.
        if (!uri.startsWith("file:") && !uri.startsWith("/")) {
            artifact.put("uriBaseId", BASE);
        }
        physical.putObject("region").put("startLine", 1);
        return location;
    }

    /**
     * A path as a SARIF artifact URI, built from the string alone (ruling 13): the writer is pure, so it never asks
     * the file system or the operating system ({@code Path.toUri()} stats the file on Unix to decide on a trailing
     * {@code /}). Backslashes become {@code /}. A path that starts with {@code /} or with a drive letter
     * ({@code C:\} or {@code C:/}) is absolute and becomes a {@code file:} URI, with a {@code /} before the drive
     * letter; any other path is a relative URI reference. {@link URI} percent-encodes spaces and non-ASCII text.
     */
    static String artifactUri(String path) {
        String slashed = path.replace('\\', '/');
        boolean drive = DRIVE.matcher(slashed).lookingAt();
        try {
            if (drive || slashed.startsWith("/")) {
                return new URI("file", "", drive ? "/" + slashed : slashed, null).toASCIIString();
            }
            // RFC 3986 section 4.2: a first segment with a colon would read as a scheme, so ./ goes in front.
            int slash = slashed.indexOf('/');
            String firstSegment = slash < 0 ? slashed : slashed.substring(0, slash);
            return new URI(null, null, firstSegment.indexOf(':') >= 0 ? "./" + slashed : slashed, null)
                    .toASCIIString();
        } catch (URISyntaxException e) {
            return percentEncoded(slashed);
        }
    }

    /**
     * {@code file}, relative to the repository folder {@code repoDir} as fix.files are, as a path relative to the
     * folder the check ran in (issue #8). Built from the strings alone, like {@link #artifactUri}: backslashes become
     * {@code /}, and the folder's leading {@code ./} and trailing {@code /} go. The default folder, {@code .}, or none
     * leaves {@code file} as it is; an absolute folder makes an absolute path.
     */
    static String inRepository(String repoDir, String file) {
        if (repoDir == null) {
            return file;
        }
        String folder = repoDir.replace('\\', '/');
        while (folder.startsWith("./")) {
            folder = folder.substring(2);
        }
        if (folder.equals(".")) {
            return file;
        }
        while (folder.length() > 1 && folder.endsWith("/")) {
            folder = folder.substring(0, folder.length() - 1);
        }
        if (folder.isEmpty()) {
            return file;
        }
        return folder.endsWith("/") ? folder + file : folder + "/" + file;
    }

    /** {@code text} with every UTF-8 byte of a character outside RFC 3986's unreserved set and {@code /} encoded. */
    static String percentEncoded(String text) {
        StringBuilder b = new StringBuilder();
        for (byte value : text.getBytes(StandardCharsets.UTF_8)) {
            int c = value & 0xFF;
            if (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
                    || c == '-' || c == '.' || c == '_' || c == '~' || c == '/') {
                b.append((char) c);
            } else {
                b.append('%').append(HexFormat.of().withUpperCase().toHexDigits(value));
            }
        }
        return b.toString();
    }

    /** SARIF 2.1.0 section 3.11.6: {@code [text](n)} in a message is a link, so the brackets and backslash escape. */
    static String escapeLinks(String text) {
        return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]");
    }

    private static String sha256(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is part of every Java runtime", e);
        }
    }
}
