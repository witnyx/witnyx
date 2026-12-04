package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Parses {@code --output FORMAT=PATH} (spec §9; Plan 3A ruling 16). */
final class OutputTargets {

    enum Format {
        TEXT, MARKDOWN, HTML, SARIF, JSON;

        String id() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    private static final String FORMAT_HINT =
            "Write FORMAT=PATH with FORMAT text, markdown, html, sarif or json, for example --output json=report.json.";

    private OutputTargets() {
    }

    /**
     * The files to write per format, formats in first-seen order. The same file named twice for one format is
     * written once; one file for two formats is refused.
     */
    static Map<Format, List<Path>> parse(List<String> outputs) {
        return parse(outputs, EnumSet.allOf(Format.class), null);
    }

    /**
     * As {@link #parse(List)}, for a command that writes only the {@code allowed} formats; any other known format is
     * refused with {@code refusal}, such as "diff writes only text, markdown and json".
     */
    static Map<Format, List<Path>> parse(List<String> outputs, Set<Format> allowed, String refusal) {
        Map<Format, List<Path>> targets = new LinkedHashMap<>();
        Map<Path, Format> claimed = new HashMap<>();
        for (String output : outputs) {
            int eq = output.indexOf('=');
            if (eq < 0) {
                throw error("--output '" + output + "' is not FORMAT=PATH.", FORMAT_HINT);
            }
            String name = output.substring(0, eq).strip();
            String path = output.substring(eq + 1).strip();
            if (name.isEmpty()) {
                throw error("--output '" + output + "' has no format.", FORMAT_HINT);
            }
            Format format = Arrays.stream(Format.values())
                    .filter(f -> f.id().equalsIgnoreCase(name))
                    .findFirst()
                    .orElseThrow(() -> error("--output '" + output + "' has an unknown format '" + name + "'.",
                            "Supported formats: text, markdown, html, sarif, json."));
            if (!allowed.contains(format)) {
                throw error("--output '" + output + "' names a format that " + refusal + ".",
                        "Write FORMAT=PATH with FORMAT " + allowed.stream().map(Format::id)
                                .collect(Collectors.joining(", ")) + ".");
            }
            if (path.isEmpty()) {
                throw error("--output '" + output + "' has no path.", FORMAT_HINT);
            }
            if (path.equals("-")) {
                throw error("--output '" + output + "' would write to standard output, which this version does "
                        + "not support.", "Write the report to a file, for example --output json=report.json.");
            }
            Path file;
            try {
                file = Path.of(path);
            } catch (InvalidPathException e) {
                throw error("--output '" + output + "' has an invalid path: " + e.getReason() + ".", FORMAT_HINT);
            }
            Format previous = claimed.putIfAbsent(file.toAbsolutePath().normalize(), format);
            if (previous == format) {
                continue;
            }
            if (previous != null) {
                throw error("--output names " + path + " for both " + previous.id() + " and " + format.id() + ".",
                        "Give each format its own file.");
            }
            targets.computeIfAbsent(format, f -> new ArrayList<>()).add(file);
        }
        Map<Format, List<Path>> result = new LinkedHashMap<>();
        targets.forEach((format, paths) -> result.put(format, List.copyOf(paths)));
        return Collections.unmodifiableMap(result);
    }

    /**
     * Writes {@code content} to {@code path}, creating the missing folders. A failure is WX-CONFIG naming the file;
     * the report and the error document are both written this way.
     */
    static void write(Path path, String content) {
        try {
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(path, content);
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG, "Could not write " + path + ": " + e.getMessage(),
                    "Check that the folder exists and is writable.", false, e);
        }
    }

    private static WitnyxException error(String message, String hint) {
        return new WitnyxException(ErrorCode.CONFIG, message, hint, false);
    }
}
