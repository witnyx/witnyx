package com.witnyx.cli.mcp;

import com.witnyx.cli.CacheDirOption;
import com.witnyx.cli.Environment;
import com.witnyx.cli.ErrorOutput;
import com.witnyx.cli.FeedUrls;
import com.witnyx.cli.RepoDirOption;
import com.witnyx.cli.TimeoutOption;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.TerminalText;
import io.modelcontextprotocol.json.TypeRef;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpServerSession;
import io.modelcontextprotocol.spec.McpServerTransport;
import io.modelcontextprotocol.spec.McpServerTransportProvider;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;
import reactor.core.publisher.Mono;

import java.io.File;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.net.URI;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;

/**
 * {@code witnyx mcp} (spec §12.5; Plan 5 rulings 1 to 5): an MCP server on standard input and output, for
 * coding agents.
 *
 * <ul>
 *   <li>The server's root is the real path of {@code --repo-dir} (Plan 5 ruling 12). It must be a repository: the
 *       file-system root, the user's home folder and any folder that contains it confine nothing, and some clients
 *       start servers there, so each one is refused.</li>
 *   <li>It serves until the session ends, then exits 0. The session ends when the client closes standard input, or
 *       when the SDK stops reading after a line that is not JSON-RPC, so the process never outlives it.</li>
 *   <li>When the session ends any other way than at the end of standard input, one line on standard error says so
 *       and why, as far as it is known: standard input or output failed, or the SDK ended the session (after a line
 *       that is not JSON-RPC, or when a request to the client such as {@code roots/list} failed; SDK 2.1.0 has no
 *       way to ignore {@code notifications/roots/list_changed}).</li>
 *   <li>Standard output carries only JSON-RPC. While the server runs, {@code System.out} points at standard error,
 *       so nothing else can write there (Global Constraints).</li>
 *   <li>An error in the options is printed on standard error before the server starts, with exit code 2.</li>
 * </ul>
 */
@Command(name = "mcp", mixinStandardHelpOptions = true,
        description = "Start an MCP server for coding agents on standard input and output. It runs until the "
                + "client closes standard input.")
public final class McpCommand implements Callable<Integer> {

    /** Why a session ended before standard input closed, when neither standard input nor output failed. */
    private static final String ENDED_EARLY = "The MCP session ended before standard input closed. The server ends "
            + "it after a line that is not JSON-RPC, or when a request to the client, such as roots/list, fails.";

    private final Environment environment;

    @Spec
    CommandSpec spec;

    @Mixin
    RepoDirOption repo = new RepoDirOption();

    @Mixin
    CacheDirOption cacheDir = new CacheDirOption();

    @Mixin
    TimeoutOption timeout = new TimeoutOption();

    /** The four hidden test options, as on check: null when not given, loopback only (Plan 4A ruling 2). */
    @Option(names = "--osv-url", hidden = true)
    URI osvUrl;

    @Option(names = "--kev-url", hidden = true)
    URI kevUrl;

    @Option(names = "--euvd-url", hidden = true)
    URI euvdUrl;

    @Option(names = "--eol-url", hidden = true)
    URI eolUrl;

    public McpCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() throws InterruptedException {
        McpContext context;
        try {
            context = new McpContext(repositoryRoot(realPath(repo.directory())), cacheDir.cache().dir(),
                    timeout.budget(), FeedUrls.of(osvUrl, kevUrl, euvdUrl, eolUrl), Clock.systemUTC(),
                    new ReportCache());
        } catch (WitnyxException e) {
            return ErrorOutput.fail(e, spec.commandLine(), false, List.of());
        }
        WatchedInput stdin = new WatchedInput(environment.stdin());
        PrintStream stdout = System.out;
        System.setOut(System.err);
        try {
            SessionWatch transport = new SessionWatch(new StdioServerTransportProvider(
                    WitnyxMcpServer.jsonMapper(), stdin, stdout));
            McpSyncServer server = WitnyxMcpServer.start(transport, context);
            try {
                transport.awaitEnd();
            } finally {
                server.close();
            }
            Optional<String> reason = endReason(stdin, stdout);
            if (reason.isPresent()) {
                PrintWriter err = spec.commandLine().getErr();
                err.println(ErrorOutput.PREFIX + TerminalText.safe(reason.get()));
                err.flush();
            }
            return 0;
        } finally {
            System.setOut(stdout);
        }
    }

    /**
     * {@code root}, unless it is the file-system root, the user's home folder or a folder that contains it, such as
     * {@code /Users}, compared by real path. The home folder is {@code HOME} (or {@code USERPROFILE} on Windows) from
     * the command's environment, and also the account's home folder as Java knows it ({@code user.home}), so a client
     * that starts the server without the variable is refused too (audit 2026-12-02).
     */
    private Path repositoryRoot(Path root) {
        if (root.getParent() == null) {
            throw notARepository(root, "is the file-system root");
        }
        for (String home : new String[] {
                environment.variables().get(File.separatorChar == '\\' ? "USERPROFILE" : "HOME"),
                System.getProperty("user.home")}) {
            Path folder = realFolder(home);
            if (root.equals(folder)) {
                throw notARepository(root, "is the home folder");
            }
            if (folder != null && folder.startsWith(root)) {
                throw notARepository(root, "contains the home folder");
            }
        }
        return root;
    }

    /** The real path of {@code path}; null when it is unset, blank or names no folder. */
    private static Path realFolder(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        try {
            return Path.of(path).toRealPath();
        } catch (IOException | InvalidPathException e) {
            return null;
        }
    }

    private static WitnyxException notARepository(Path root, String why) {
        return new WitnyxException(ErrorCode.CONFIG, "witnyx mcp needs a repository folder; " + root + " "
                + why + ".", "Pass --repo-dir with the repository the agent works on.", false);
    }

    /**
     * Why the session ended, for one line on standard error; empty when it ended at the end of standard input, as a
     * session should. A read interrupted by the SDK, which stops reading when it ends a session, is not a failure.
     */
    private static Optional<String> endReason(WatchedInput stdin, PrintStream stdout) {
        if (stdin.failure() != null) {
            return Optional.of("The MCP session ended: standard input could not be read (" + stdin.failure() + ").");
        }
        if (stdout.checkError()) {
            return Optional.of("The MCP session ended: standard output could not be written.");
        }
        return stdin.ended() ? Optional.empty() : Optional.of(ENDED_EARLY);
    }

    /** The server's root: the real path of {@code --repo-dir}, as {@code init} reads it (Plan 5 ruling 12). */
    private static Path realPath(Path repoDir) {
        try {
            return repoDir.toRealPath();
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG, "Could not read --repo-dir " + repoDir + ": "
                    + e.getMessage(), "Check that the folder exists and is readable.", false, e);
        }
    }

    /** Standard input, watched: whether it reached its end, and why reading it failed. */
    private static final class WatchedInput extends FilterInputStream {

        private volatile boolean ended;
        private volatile String failure;

        WatchedInput(InputStream in) {
            super(in);
        }

        boolean ended() {
            return ended;
        }

        /** The reason the first failed read gave, or null. */
        String failure() {
            return failure;
        }

        @Override
        public int read() throws IOException {
            try {
                int b = super.read();
                if (b < 0) {
                    ended = true;
                }
                return b;
            } catch (IOException e) {
                failed(e);
                throw e;
            }
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            try {
                int count = super.read(buffer, offset, length);
                if (count < 0) {
                    ended = true;
                }
                return count;
            } catch (IOException e) {
                failed(e);
                throw e;
            }
        }

        private void failed(IOException e) {
            if (!(e instanceof InterruptedIOException) && failure == null) {
                failure = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            }
        }
    }

    /**
     * The stdio transport, watched: {@link #awaitEnd()} returns once the SDK has closed the session. Every other
     * call goes to the SDK's transport unchanged.
     */
    private static final class SessionWatch implements McpServerTransportProvider {

        private final McpServerTransportProvider delegate;
        private final CountDownLatch ended = new CountDownLatch(1);

        SessionWatch(McpServerTransportProvider delegate) {
            this.delegate = delegate;
        }

        void awaitEnd() throws InterruptedException {
            ended.await();
        }

        @Override
        public void setSessionFactory(McpServerSession.Factory sessionFactory) {
            delegate.setSessionFactory(transport -> sessionFactory.create(new McpServerTransport() {
                @Override
                public Mono<Void> sendMessage(McpSchema.JSONRPCMessage message) {
                    return transport.sendMessage(message);
                }

                @Override
                public <T> T unmarshalFrom(Object data, TypeRef<T> typeRef) {
                    return transport.unmarshalFrom(data, typeRef);
                }

                @Override
                public List<String> protocolVersions() {
                    return transport.protocolVersions();
                }

                @Override
                public Mono<Void> closeGracefully() {
                    return transport.closeGracefully().doFinally(signal -> ended.countDown());
                }

                @Override
                public void close() {
                    try {
                        transport.close();
                    } finally {
                        ended.countDown();
                    }
                }
            }));
        }

        @Override
        public Mono<Void> notifyClients(String method, Object params) {
            return delegate.notifyClients(method, params);
        }

        @Override
        public Mono<Void> notifyClient(String sessionId, String method, Object params) {
            return delegate.notifyClient(sessionId, method, params);
        }

        @Override
        public List<String> protocolVersions() {
            return delegate.protocolVersions();
        }

        @Override
        public Mono<Void> closeGracefully() {
            return delegate.closeGracefully();
        }

        @Override
        public void close() {
            delegate.close();
        }
    }
}
