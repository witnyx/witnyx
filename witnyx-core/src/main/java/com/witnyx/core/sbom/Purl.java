package com.witnyx.core.sbom;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * A package URL (https://github.com/package-url/purl-spec), reduced to the parts Witnyx matches on.
 * Qualifiers and subpath are dropped; namespace, name and version are stored decoded. {@link PurlQualifiers} reads the
 * two qualifiers Witnyx uses beside it, so they never change equality or the canonical form.
 */
public record Purl(String type, String namespace, String name, String version) {

    public Purl {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(name, "name");
        type = type.toLowerCase(Locale.ROOT);
        switch (type) {
            case "pypi" -> name = name.toLowerCase(Locale.ROOT).replace('_', '-');
            case "github", "bitbucket" -> {
                name = name.toLowerCase(Locale.ROOT);
                namespace = namespace == null ? null : namespace.toLowerCase(Locale.ROOT);
            }
            default -> {
                // Other types keep their case (purl-spec type definitions).
            }
        }
    }

    public static Optional<Purl> tryParse(String raw) {
        try {
            return Optional.of(parse(raw));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public static Purl parse(String raw) {
        if (raw == null || !raw.startsWith("pkg:")) {
            throw new IllegalArgumentException("Not a package URL: " + raw);
        }
        // The slashes after the scheme are skipped in one step: one copy per slash took time in proportion to their
        // number times the value's length (issue #19).
        int start = 4;
        while (start < raw.length() && raw.charAt(start) == '/') {
            start++;
        }
        String s = raw.substring(start);
        int hash = s.indexOf('#');
        if (hash >= 0) {
            s = s.substring(0, hash);
        }
        int question = s.indexOf('?');
        if (question >= 0) {
            s = s.substring(0, question);
        }
        int firstSlash = s.indexOf('/');
        if (firstSlash < 0) {
            throw new IllegalArgumentException("Package URL has no name: " + raw);
        }
        String type = s.substring(0, firstSlash).toLowerCase(Locale.ROOT);
        String rest = s.substring(firstSlash + 1);
        String version = null;
        int at = versionSeparator(rest);
        if (at >= 0) {
            version = decode(rest.substring(at + 1));
            rest = rest.substring(0, at);
        }
        int nameSeparator = rest.lastIndexOf('/');
        String namespace = nameSeparator >= 0 ? decode(rest.substring(0, nameSeparator)) : null;
        String name = decode(nameSeparator >= 0 ? rest.substring(nameSeparator + 1) : rest);
        if (type.isEmpty() || name.isEmpty()) {
            throw new IllegalArgumentException("Package URL has no type or name: " + raw);
        }
        if (namespace != null && namespace.isEmpty()) {
            namespace = null;
        }
        if (version != null && version.isEmpty()) {
            version = null;
        }
        return new Purl(type, namespace, name, version);
    }

    /** Canonical form without qualifiers or subpath, e.g. {@code pkg:npm/%40angular/core@17.0.0}. */
    public String canonical() {
        StringBuilder b = new StringBuilder("pkg:").append(type).append('/');
        if (namespace != null) {
            for (String segment : namespace.split("/")) {
                b.append(encode(segment)).append('/');
            }
        }
        b.append(encode(name));
        if (version != null) {
            b.append('@').append(encode(version));
        }
        return b.toString();
    }

    public Purl withoutVersion() {
        return new Purl(type, namespace, name, null);
    }

    /** The name people recognise: {@code group:artifact} for Maven, {@code namespace/name} elsewhere. */
    public String displayName() {
        if (namespace == null) {
            return name;
        }
        return "maven".equals(type) ? namespace + ":" + name : namespace + "/" + name;
    }

    @Override
    public String toString() {
        return canonical();
    }

    /**
     * The index of the {@code @} that starts the version, or -1. An {@code @} at the start of a path
     * segment (an unencoded npm scope such as {@code @angular/core}) is not a version separator.
     */
    private static int versionSeparator(String rest) {
        for (int i = 1; i < rest.length(); i++) {
            if (rest.charAt(i) == '@' && rest.charAt(i - 1) != '/') {
                return i;
            }
        }
        return -1;
    }

    /** Percent-decodes, keeping a plus sign literal. Throws IllegalArgumentException on a broken escape. */
    static String decode(String s) {
        return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    /** Percent-encodes like the purl spec: {@code :} and {@code ~} stay literal. */
    private static String encode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8)
                .replace("+", "%20")
                .replace("%3A", ":")
                .replace("%7E", "~");
    }
}
