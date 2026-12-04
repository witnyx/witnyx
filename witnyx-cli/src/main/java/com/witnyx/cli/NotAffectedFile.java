package com.witnyx.cli;

import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.repo.RepositoryPaths;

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
import java.util.UUID;
import java.util.function.Function;

/**
 * Reads and replaces .witnyx.yml at the top of a repository for the commands that add pending entries to it: the MCP
 * tool {@code propose_not_affected} (Plan 5 ruling 9) and {@code witnyx vex import} (Plan X3). The file is read only
 * when it is a regular file directly in the folder's real path, never through a link, and it is replaced atomically.
 * Each problem is the error that {@code refusal} makes from a message, so the caller's hint can hold the entries.
 *
 * <p>Public, because {@code propose_not_affected} lives in {@code com.witnyx.cli.mcp}.
 */
public final class NotAffectedFile {

    private NotAffectedFile() {
    }

    /**
     * The file's text, or null when there is none. {@code root} is a real path. Only a regular file directly in it is
     * read, never through a link (Plan 4A's RepositoryPaths): the folder is a real path, and the file itself is not a
     * link, so its real path is inside the repository. It is opened without following links, read up to
     * ConfigLoader's cap, and decoded strictly as UTF-8, so the bytes that are written back are the owner's own.
     */
    public static String read(Path root, Path file, Function<String, WitnyxException> refusal) {
        if (RepositoryPaths.firstLink(root, ConfigLoader.DEFAULT_FILE).isPresent()) {
            throw refusal.apply(file + " is a symbolic link, so nothing was written.");
        }
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw refusal.apply(file + " is not a regular file, so nothing was written.");
        }
        byte[] bytes;
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            bytes = in.readNBytes(NotAffectedEditor.MAX_BYTES + 1);
        } catch (IOException e) {
            throw refusal.apply("Could not read " + file + ": " + e.getMessage() + ".");
        }
        if (bytes.length > NotAffectedEditor.MAX_BYTES) {
            throw refusal.apply(file + " is larger than 256 KiB, so nothing was written.");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw refusal.apply(file + " is not UTF-8 text, so nothing was written.");
        }
    }

    /**
     * Writes {@code text} to a new temporary file next to {@code file} and moves it over {@code file} in one step. A
     * rename replaces whatever is at the path, a link included, and never writes through it. The temporary file
     * gets the old file's POSIX permissions, so the owner's settings stay.
     */
    public static void write(Path root, Path file, String text, Function<String, WitnyxException> refusal) {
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
            throw refusal.apply("Could not write " + file + ": " + e.getMessage() + "; nothing was written.");
        } finally {
            try {
                Files.deleteIfExists(temp);
            } catch (IOException e) {
                // the move succeeded, or the write failed before the file existed
            }
        }
    }
}
