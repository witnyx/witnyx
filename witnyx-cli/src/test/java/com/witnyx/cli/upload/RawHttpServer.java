package com.witnyx.cli.upload;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A loopback server for the answers {@code StubHttpServer} cannot stage, because it always reads the whole request
 * and writes a whole answer: a connection closed in the middle of the request's body, a connection closed without an
 * answer, an answer whose body breaks off or never ends, and a server that does not speak TLS. It reads each
 * request's head, then runs its script on the connection, each on its own virtual thread.
 */
final class RawHttpServer implements AutoCloseable {

    /** What the server does with one connection after reading the request's head. */
    @FunctionalInterface
    interface Script {
        void run(Socket socket, long contentLength) throws IOException;
    }

    /** What the service's container reads of a body it refused early, before it closes the connection. */
    static final int DRAINED = 2 * 1024 * 1024;

    /** The head of a 201 answer that announces a body of 1,000 bytes. */
    private static final byte[] CREATED_HEAD = ("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
            + "Content-Length: 1000\r\n\r\n").getBytes(StandardCharsets.US_ASCII);

    private final ServerSocket server;
    private final Script script;
    private final boolean readsHead;
    private final AtomicInteger connections = new AtomicInteger();
    private final List<Socket> sockets = new CopyOnWriteArrayList<>();

    private RawHttpServer(ServerSocket server, Script script, boolean readsHead) {
        this.server = server;
        this.script = script;
        this.readsHead = readsHead;
        Thread.ofVirtual().start(this::accept);
    }

    /** A server that reads each request's head, then runs {@code script}. */
    static RawHttpServer start(Script script) throws IOException {
        return new RawHttpServer(bind(), script, true);
    }

    /**
     * A server that runs {@code script} as soon as it accepts a connection, before it reads anything, with a content
     * length of -1: for a client that does not start with an HTTP head, such as a TLS client.
     */
    static RawHttpServer startBeforeReading(Script script) throws IOException {
        return new RawHttpServer(bind(), script, false);
    }

    private static ServerSocket bind() throws IOException {
        ServerSocket server = new ServerSocket();
        // A small receive buffer: once the server stops reading, the client's body is held back sooner.
        server.setReceiveBufferSize(16 * 1024);
        server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        return server;
    }

    URI baseUri() {
        return URI.create("http://127.0.0.1:" + server.getLocalPort());
    }

    /** How many connections the server accepted. */
    int connections() {
        return connections.get();
    }

    /**
     * What the service's container does after an early refusal of a large body: it reads {@link #DRAINED} bytes of the
     * body, then closes the connection, here with a reset, so the client's next write fails.
     */
    static void drainThenReset(Socket socket, long contentLength) throws IOException {
        socket.getInputStream().skipNBytes(Math.min(contentLength, DRAINED));
        socket.setSoLinger(true, 0);
        socket.close();
    }

    /** Answers with a line of plain text and closes: a TLS client's handshake fails before it sends its request. */
    static void notTls(Socket socket, long contentLength) throws IOException {
        socket.getOutputStream().write("this is not TLS\r\n".getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
    }

    /** Reads the whole body, then closes the connection without an answer. */
    static void closeAfterBody(Socket socket, long contentLength) throws IOException {
        socket.getInputStream().skipNBytes(contentLength);
    }

    /** Reads the whole body, sends a 201's head and 10 of the 1,000 bytes it announces, then closes. */
    static void createdThenBreakOff(Socket socket, long contentLength) throws IOException {
        socket.getInputStream().skipNBytes(contentLength);
        OutputStream out = socket.getOutputStream();
        out.write(CREATED_HEAD);
        out.write("{\"uploadVe".getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /** Reads the whole body, sends a 201's head, then sends nothing more until the client closes. */
    static void createdThenStall(Socket socket, long contentLength) throws IOException {
        InputStream in = socket.getInputStream();
        in.skipNBytes(contentLength);
        socket.getOutputStream().write(CREATED_HEAD);
        socket.getOutputStream().flush();
        while (in.read() >= 0) {
            // wait for the client to give up
        }
    }

    private void accept() {
        while (!server.isClosed()) {
            try {
                Socket socket = server.accept();
                connections.incrementAndGet();
                sockets.add(socket);
                Thread.ofVirtual().start(() -> serve(socket));
            } catch (IOException e) {
                return; // the server was closed
            }
        }
    }

    private void serve(Socket socket) {
        try (socket) {
            script.run(socket, readsHead ? readHead(socket.getInputStream()) : -1);
        } catch (IOException e) {
            // the client or the test closed the connection
        }
    }

    /** Reads the request line and the headers, up to the blank line; returns Content-Length, or 0 without one. */
    private static long readHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        String end = "\r\n\r\n";
        int matched = 0;
        while (matched < end.length()) {
            int b = in.read();
            if (b < 0) {
                throw new EOFException("the request ended inside its head");
            }
            head.append((char) b);
            matched = b == end.charAt(matched) ? matched + 1 : b == '\r' ? 1 : 0;
        }
        for (String line : head.toString().split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).equalsIgnoreCase("Content-Length")) {
                return Long.parseLong(line.substring(colon + 1).strip());
            }
        }
        return 0;
    }

    @Override
    public void close() throws IOException {
        server.close();
        for (Socket socket : sockets) {
            socket.close();
        }
    }
}
