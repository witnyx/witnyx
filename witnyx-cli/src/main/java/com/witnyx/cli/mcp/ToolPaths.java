package com.witnyx.cli.mcp;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Where a tool's path argument leads (Plan 5 ruling 12). A tool argument is untrusted, because an agent can be
 * steered by text it reads, and a parse error on a file would echo part of that file into the agent's context. So
 * every path a tool reads or writes must lie, by its real path, inside the server's root: the real path of
 * {@code mcp --repo-dir}. A link or {@code ..} that leads out of the root is refused before anything is read. The
 * error names the argument, never the path or anything in a file.
 */
final class ToolPaths {

    private static final String HINT = "Give a path inside the folder witnyx mcp was started for, relative to "
            + "that folder; for a repository elsewhere, start a server there.";

    private ToolPaths() {
    }

    /**
     * {@code argument}, resolved against {@code root} when it is relative, as an absolute path inside the real path
     * of {@code root}. The part of the path that exists is taken by its real path, so a link on the way is followed
     * and checked; the rest, which does not exist yet, is added as written and normalised. A path that does not
     * exist is returned all the same: the caller then reports it as missing, after this check.
     *
     * @param name the argument's name, for the message
     * @throws WitnyxException WX-CONFIG {@code <name> is outside the folder this MCP server was started for.}
     *                              when the path leads outside the root, or through a link that leads nowhere;
     *                              WX-CONFIG when it is not a valid path
     */
    static Path resolve(Path root, String argument, String name) {
        Path realRoot;
        try {
            realRoot = root.toRealPath();
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG,
                    "The folder this MCP server was started for cannot be read.",
                    "Start witnyx mcp again, in the repository folder.", false, e);
        }
        Path path;
        try {
            path = realRoot.resolve(argument);
        } catch (InvalidPathException e) {
            throw new WitnyxException(ErrorCode.CONFIG, name + " is not a valid path.", HINT, false, e);
        }
        Path resolved = path;
        boolean again = true;
        while (again) {
            Path existing = resolved;
            List<Path> missing = new ArrayList<>(); // the names below `existing` that do not exist, the last one first
            while (!Files.exists(existing, LinkOption.NOFOLLOW_LINKS)) {
                if (existing.getParent() == null) {
                    throw outside(name);
                }
                missing.add(existing.getFileName());
                existing = existing.getParent();
            }
            try {
                resolved = existing.toRealPath();
            } catch (IOException e) {
                throw outside(name); // a link that leads nowhere: where it would lead later is unknown
            }
            // A ".." among the names that do not exist is tidied as text, which can step back into an existing link
            // whose real path was never taken: walk the tidied path again, which has no ".." left, so it is exact.
            again = missing.stream().anyMatch(n -> n.toString().equals(".."));
            for (int i = missing.size() - 1; i >= 0; i--) {
                resolved = resolved.resolve(missing.get(i));
            }
            resolved = resolved.normalize();
        }
        if (!resolved.startsWith(realRoot)) {
            throw outside(name);
        }
        return resolved;
    }

    private static WitnyxException outside(String name) {
        return new WitnyxException(ErrorCode.CONFIG,
                name + " is outside the folder this MCP server was started for.", HINT, false);
    }
}
