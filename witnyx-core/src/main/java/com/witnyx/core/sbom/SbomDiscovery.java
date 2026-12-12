package com.witnyx.core.sbom;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.repo.RepositoryPaths;

import java.io.IOException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Finds the SBOM in a repository when the user names none (spec §9; Plan 3B ruling 2).
 *
 * <ul>
 *   <li>The patterns are tried in order, and the first with a match wins. A glob looks only at the top folder.</li>
 *   <li>Two matches for one pattern are WX-SBOM-AMBIGUOUS; no match is WX-SBOM-NOT-FOUND.</li>
 *   <li>A symbolic link is never picked, nor a file reached through a linked folder: a fork's pull request could
 *       otherwise point bom.json at a secret, and a parse error would print part of it. The not-found message
 *       names what was skipped.</li>
 *   <li>The result is {@code repoDir} resolved against the match and normalised, so {@code .} gives
 *       {@code bom.json}, not {@code ./bom.json}.</li>
 * </ul>
 */
public final class SbomDiscovery {

    /** The spec's patterns, in its order. A pattern that starts with {@code *} is a glob over the top folder. */
    public static final List<String> PATTERNS = List.of("bom.json", "bom.xml", "*.cdx.json", "*.cdx.xml",
            "*.spdx.json", "target/bom.json", "build/reports/bom.json");

    private SbomDiscovery() {
    }

    /**
     * The SBOM to check in {@code repoDir}.
     *
     * @throws WitnyxException WX-SBOM-AMBIGUOUS when the first pattern with a match has several, listing
     *                              them; WX-SBOM-NOT-FOUND when no pattern matches, naming the links it skipped
     */
    public static Path find(Path repoDir) {
        return find(repoDir, SbomHints.COMMAND_LINE);
    }

    /**
     * Like {@link #find(Path)}, with the caller's hints (issue #9). An MCP tool's hints name its sbom argument, where
     * - is a file name.
     */
    public static Path find(Path repoDir, SbomHints hints) {
        List<Path> skipped = new ArrayList<>();
        for (String pattern : PATTERNS) {
            List<Path> matches = new ArrayList<>();
            for (String name : candidates(repoDir, pattern)) {
                Path file = repoDir.resolve(name);
                if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                if (RepositoryPaths.firstLink(repoDir, name).isPresent()) {
                    skipped.add(file.normalize());
                } else if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    matches.add(file.normalize());
                }
                // Anything else, such as a folder named bom.json, is not an SBOM.
            }
            if (matches.size() > 1) {
                throw new WitnyxException(ErrorCode.SBOM_AMBIGUOUS,
                        "Several SBOMs match " + pattern + " in " + where(repoDir) + ": " + join(matches) + ".",
                        hints.several(), false);
            }
            if (matches.size() == 1) {
                return matches.getFirst();
            }
        }
        String message = "No SBOM found in " + where(repoDir) + ". Looked for " + String.join(", ", PATTERNS) + ".";
        if (!skipped.isEmpty()) {
            message += " Symbolic links are never used, so these were skipped: " + join(skipped) + ".";
        }
        throw new WitnyxException(ErrorCode.SBOM_NOT_FOUND, message, hints.none() + " " + SbomLoader.GENERATE_HINT,
                false);
    }

    /** How messages name {@code repoDir}: "the current directory" for {@code .}. */
    static String where(Path repoDir) {
        String shown = repoDir.normalize().toString();
        return shown.isEmpty() ? "the current directory" : shown;
    }

    /** The names a pattern stands for: the pattern itself, or for a glob the top folder's matching names, sorted. */
    private static List<String> candidates(Path repoDir, String pattern) {
        if (!pattern.startsWith("*")) {
            return List.of(pattern);
        }
        List<String> names = new ArrayList<>();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(repoDir, pattern)) {
            for (Path entry : entries) {
                names.add(entry.getFileName().toString());
            }
        } catch (IOException | DirectoryIteratorException e) {
            return List.of(); // an unreadable folder has no candidates; "no SBOM found" follows
        }
        names.sort(null); // the file system's order differs between machines; the message's must not
        return names;
    }

    private static String join(List<Path> paths) {
        return paths.stream().map(Path::toString).collect(Collectors.joining(", "));
    }
}
