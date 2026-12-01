package com.witnyx.cli.upload;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Holds the lock of a lock file in a process of its own, for {@link GapStoreTest}: it locks the file its argument
 * names, prints {@code locked}, and lets go when its standard input closes. A lock held by another process is what
 * keeps two uploads apart; a second channel in the test's own JVM only shows {@code OverlappingFileLockException}.
 */
final class LockHolder {

    private LockHolder() {
    }

    public static void main(String[] args) throws IOException {
        try (FileChannel channel = FileChannel.open(Path.of(args[0]), StandardOpenOption.CREATE,
                StandardOpenOption.WRITE);
             FileLock lock = channel.lock()) {
            System.out.println("locked");
            System.out.flush();
            while (System.in.read() != -1) {
                // Wait until the test closes standard input.
            }
        }
    }
}
