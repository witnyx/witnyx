package com.witnyx.core.repo;

import com.witnyx.core.sbom.Purl;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitOption;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The manifest files in a repository that likely declare a package (spec §7.1; Plan 3A ruling 10).
 *
 * <p>The repository is scanned once. The scan starts at the real path of the repository, goes at most four
 * folders deep, never follows links, skips hidden, dependency and build-output folders, and stops after
 * {@link #MAX_ENTRIES} entries. Only the first 256 KiB of each manifest is read, and at most
 * {@link #MAX_TOTAL_BYTES} (16 MiB) in all, so a pull request full of manifests cannot exhaust CI memory. A
 * manifest past that budget is listed without its contents: it can still be a root fallback, but it never
 * matches by content. The contents are used for matching only, never printed. Unreadable files and folders are
 * skipped: a hint never fails the check.
 *
 * <p>Not thread-safe: {@code ReleaseCheck} builds one per run and uses it from one thread.
 */
public final class ManifestIndex {

    public static final int MAX_ENTRIES = 10_000;
    static final int MAX_FOLDERS = 4;
    static final int MAX_BYTES = 256 * 1024;
    /** The read budget of one scan (Plan 3A ruling 10). */
    static final long MAX_TOTAL_BYTES = 16L * 1024 * 1024;
    static final int MAX_FILES = 5;

    private static final Set<String> SKIPPED_FOLDERS =
            Set.of("node_modules", "target", "build", "dist", "out", "vendor", "venv", "__pycache__");
    private static final Set<String> TYPES = Set.of("maven", "npm", "pypi", "nuget", "golang");
    private static final Set<String> CASE_INSENSITIVE = Set.of("pypi", "nuget");
    /** PEP 503: in a Python project name, a run of '-', '_' and '.' is one separator. */
    private static final Pattern PYTHON_SEPARATORS = Pattern.compile("[-_.]+");

    /**
     * A manifest: its path relative to the repository with '/' separators, its folder depth, its purl type and the
     * text read from it ("" when the read budget was spent before it).
     */
    private record Manifest(String path, int depth, String type, String content) {
    }

    private final List<Manifest> manifests;
    private final Map<String, List<String>> answers = new HashMap<>();

    private ManifestIndex(List<Manifest> manifests) {
        this.manifests = manifests;
    }

    /** An index without files: every {@link #filesFor} answer is empty. */
    public static ManifestIndex empty() {
        return new ManifestIndex(List.of());
    }

    public static ManifestIndex scan(Path repoDir) {
        return scan(repoDir, MAX_ENTRIES, MAX_TOTAL_BYTES);
    }

    static ManifestIndex scan(Path repoDir, int maxEntries) {
        return scan(repoDir, maxEntries, MAX_TOTAL_BYTES);
    }

    /** A scan with other limits; tests use small ones instead of writing 10,000 entries or 16 MiB. */
    static ManifestIndex scan(Path repoDir, int maxEntries, long maxTotalBytes) {
        Path root;
        try {
            root = repoDir.toRealPath();
        } catch (IOException | RuntimeException e) {
            return empty();
        }
        if (!Files.isDirectory(root)) {
            return empty();
        }
        List<Manifest> found = new ArrayList<>();
        try {
            // Files at depth 5 are inside four folders below the root; folders at depth 5 are not entered.
            Files.walkFileTree(root, EnumSet.noneOf(FileVisitOption.class), MAX_FOLDERS + 1, new SimpleFileVisitor<>() {
                private int entries;
                private long budget = maxTotalBytes;

                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (dir.equals(root)) {
                        return FileVisitResult.CONTINUE;
                    }
                    if (++entries > maxEntries) {
                        return FileVisitResult.TERMINATE;
                    }
                    String name = dir.getFileName().toString();
                    return name.startsWith(".") || SKIPPED_FOLDERS.contains(name)
                            ? FileVisitResult.SKIP_SUBTREE
                            : FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (++entries > maxEntries) {
                        return FileVisitResult.TERMINATE;
                    }
                    // Links are not followed, so a link is not a regular file here and is skipped.
                    String type = attrs.isRegularFile() ? typeOf(file.getFileName().toString()) : null;
                    if (type != null) {
                        // Past the read budget a manifest is not read, but it is still listed for the root fallback.
                        byte[] bytes = budget > 0 ? read(file, (int) Math.min(MAX_BYTES, budget)) : new byte[0];
                        if (bytes != null) {
                            budget -= bytes.length;
                            Path relative = root.relativize(file);
                            found.add(new Manifest(slashed(relative), relative.getNameCount() - 1, type,
                                    normalised(type, new String(bytes, StandardCharsets.UTF_8))));
                        }
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException e) {
                    return ++entries > maxEntries ? FileVisitResult.TERMINATE : FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path dir, IOException e) {
                    return FileVisitResult.CONTINUE; // an unreadable folder is skipped, not an error
                }
            });
        } catch (IOException | UncheckedIOException | SecurityException e) {
            // Keep what was found before the walk failed.
        }
        return new ManifestIndex(List.copyOf(found));
    }

    /**
     * The manifests that mention the package as a whole token, or, when none does, that ecosystem's manifests in
     * the repository root. At most five paths, shallowest first, then by path.
     */
    public List<String> filesFor(Purl purl) {
        if (purl == null || !TYPES.contains(purl.type())) {
            return List.of();
        }
        String token = switch (purl.type()) {
            case "npm", "golang" -> purl.namespace() == null ? purl.name() : purl.namespace() + "/" + purl.name();
            case "pypi" -> pep503(purl.name());
            default -> purl.name();
        };
        boolean ignoreCase = CASE_INSENSITIVE.contains(purl.type());
        return answers.computeIfAbsent(purl.type() + " " + token, key -> find(purl.type(), token, ignoreCase));
    }

    private List<String> find(String type, String token, boolean ignoreCase) {
        List<Manifest> ofType = manifests.stream().filter(m -> m.type().equals(type)).toList();
        // A case-insensitive type's content was lower-cased when it was scanned, so only the token needs it here.
        String needle = ignoreCase ? token.toLowerCase(Locale.ROOT) : token;
        List<Manifest> mentioning = ofType.stream().filter(m -> mentions(m.content(), needle, false)).toList();
        List<Manifest> chosen = !mentioning.isEmpty()
                ? mentioning
                : ofType.stream().filter(m -> m.depth() == 0).toList();
        return chosen.stream()
                .sorted(Comparator.comparingInt(Manifest::depth).thenComparing(Manifest::path))
                .limit(MAX_FILES)
                .map(Manifest::path)
                .toList();
    }

    /**
     * The content of a manifest as it is kept: lower-cased once for the ecosystems that match without case, and for
     * Python also with PEP 503's separators, as {@link #filesFor} writes the name.
     */
    private static String normalised(String type, String content) {
        if (type.equals("pypi")) {
            return pep503(content);
        }
        return CASE_INSENSITIVE.contains(type) ? content.toLowerCase(Locale.ROOT) : content;
    }

    /** PEP 503's normal form: lower case, and each run of '-', '_' and '.' written as one '-'. */
    private static String pep503(String text) {
        return PYTHON_SEPARATORS.matcher(text.toLowerCase(Locale.ROOT)).replaceAll("-");
    }

    /** True when {@code token} occurs in {@code content} not next to a letter, digit, '.', '_' or '-'. */
    static boolean mentions(String content, String token, boolean ignoreCase) {
        if (token.isEmpty()) {
            return false;
        }
        String text = ignoreCase ? content.toLowerCase(Locale.ROOT) : content;
        String needle = ignoreCase ? token.toLowerCase(Locale.ROOT) : token;
        for (int i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1)) {
            int end = i + needle.length();
            boolean startsAlone = i == 0 || !isTokenChar(text.charAt(i - 1));
            boolean endsAlone = end == text.length() || !isTokenChar(text.charAt(end));
            if (startsAlone && endsAlone) {
                return true;
            }
        }
        return false;
    }

    private static boolean isTokenChar(char c) {
        return Character.isLetterOrDigit(c) || c == '.' || c == '_' || c == '-';
    }

    /** The purl type a manifest file name declares packages for, or null. */
    static String typeOf(String fileName) {
        return switch (fileName) {
            case "pom.xml", "build.gradle", "build.gradle.kts" -> "maven";
            case "package.json" -> "npm";
            case "pyproject.toml" -> "pypi";
            case "go.mod" -> "golang";
            default -> fileName.startsWith("requirements") && fileName.endsWith(".txt") ? "pypi"
                    : fileName.toLowerCase(Locale.ROOT).endsWith(".csproj") ? "nuget" : null;
        };
    }

    /** At most the first {@code limit} bytes of {@code file}, or null when it cannot be read. */
    private static byte[] read(Path file, int limit) {
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return in.readNBytes(limit);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static String slashed(Path relative) {
        StringBuilder s = new StringBuilder();
        for (Path part : relative) {
            if (!s.isEmpty()) {
                s.append('/');
            }
            s.append(part);
        }
        return s.toString();
    }
}
