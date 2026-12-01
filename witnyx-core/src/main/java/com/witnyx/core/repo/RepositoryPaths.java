package com.witnyx.core.repo;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * "Is there a symbolic link on the way from the repository root to this path?" (Plan 4A ruling 3). SBOM discovery
 * and {@code witnyx init} both ask it, so a repository can never point either of them outside itself.
 */
public final class RepositoryPaths {

    private RepositoryPaths() {
    }

    /**
     * The first path on the way from {@code root} to {@code root.resolve(relative)} that is a symbolic link, the last
     * one included; empty when there is none. {@code root} itself is not checked, and a path that does not exist is
     * not a link. {@code relative} uses / separators.
     *
     * @throws IllegalArgumentException when {@code relative} has a {@code .} or {@code ..} part, which would walk
     *                                  a different way than the path it names
     */
    public static Optional<Path> firstLink(Path root, String relative) {
        Path current = root;
        for (Path name : root.getFileSystem().getPath(relative)) {
            if (name.toString().equals(".") || name.toString().equals("..")) {
                throw new IllegalArgumentException("A path below the repository has no . or .. parts: " + relative);
            }
            current = current.resolve(name);
            if (Files.isSymbolicLink(current)) {
                return Optional.of(current);
            }
        }
        return Optional.empty();
    }
}
