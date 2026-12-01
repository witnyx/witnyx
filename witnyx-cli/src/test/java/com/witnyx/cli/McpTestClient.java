package com.witnyx.cli;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.mcp.McpContext;
import com.witnyx.cli.mcp.WitnyxMcpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpServerTransportProvider;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

/**
 * An MCP client for tests (Plan 5, interface 2): hand-written, newline-delimited JSON-RPC, with no SDK client.
 *
 * <p>{@link #start(McpContext)} runs {@link WitnyxMcpServer} in this JVM on piped streams. {@link #connect}
 * speaks to any server, for example {@code witnyx mcp} running as a process. Public, so that the tests in
 * {@code com.witnyx.cli.mcp} can use it too. Each request waits for the
 * response with its id, for at most {@link #TIMEOUT}. Every line the server writes is kept, in order, as
 * ISO-8859-1, so a byte outside ASCII stays visible to {@link #lines()}.
 *
 * <p>The server may send requests of its own, for example {@code roots/list}. While a request waits for its
 * response, the client answers each of them, as a client would: with the answer {@link #onRequest} set for its
 * method, or with the JSON-RPC error -32601 when there is none.
 */
public final class McpTestClient implements AutoCloseable {

    /** The protocol version this client asks for: the newest that SDK 2.1.0 speaks (ruling 2). */
    public static final String PROTOCOL_VERSION = "2025-11-25";

    /** How long one request waits for its response. */
    public static final Duration TIMEOUT = Duration.ofSeconds(30);

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final OutputStream toServer;
    private final InputStream fromServer;
    private final AutoCloseable server;
    private final Thread reader;
    private final BlockingQueue<String> unread = new LinkedBlockingQueue<>();
    private final List<String> lines = new ArrayList<>();
    private final Map<String, Function<JsonNode, Object>> answers = new ConcurrentHashMap<>();
    private int nextId = 1;

    /** An answer that is a JSON-RPC error: what {@link #onRequest}'s function returns to refuse a request. */
    public record ErrorAnswer(int code, String message) {
    }

    private McpTestClient(OutputStream toServer, InputStream fromServer, AutoCloseable server) {
        this.toServer = toServer;
        this.fromServer = fromServer;
        this.server = server;
        reader = new Thread(this::readLines, "mcp-test-client");
        reader.setDaemon(true);
        reader.start();
    }

    /** {@link WitnyxMcpServer} with the tools of {@code context}, in this JVM, on piped streams. */
    public static McpTestClient start(McpContext context) {
        return start(transport -> WitnyxMcpServer.start(transport, context));
    }

    /**
     * The server that {@code server} builds on the client's piped streams, in this JVM. The tests of
     * {@code com.witnyx.cli.mcp} use it to start the server with tools of their own.
     */
    public static McpTestClient start(Function<McpServerTransportProvider, McpSyncServer> server) {
        try {
            PipedOutputStream requests = new PipedOutputStream();
            PipedInputStream serverIn = new PipedInputStream(requests, 1 << 16);
            PipedOutputStream serverOut = new PipedOutputStream();
            PipedInputStream responses = new PipedInputStream(serverOut, 1 << 16);
            McpSyncServer started = server.apply(
                    new StdioServerTransportProvider(WitnyxMcpServer.jsonMapper(), serverIn, serverOut));
            return new McpTestClient(requests, responses, started::close);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * A client for a server that reads {@code toServer} and writes {@code fromServer}, such as a process's standard
     * input and output. {@link #close()} closes {@code toServer}, then {@code onClose}, then {@code fromServer}.
     */
    public static McpTestClient connect(OutputStream toServer, InputStream fromServer, AutoCloseable onClose) {
        return new McpTestClient(toServer, new BufferedInputStream(fromServer), onClose);
    }

    /** {@code initialize}, then the {@code notifications/initialized} notification; returns the result. */
    public JsonNode initialize(String clientName) {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("protocolVersion", PROTOCOL_VERSION);
        // What real clients send: the native image needs a reflection entry for each of these records.
        params.put("capabilities", Map.of("roots", Map.of("listChanged", true), "sampling", Map.of(),
                "elicitation", Map.of()));
        params.put("clientInfo", Map.of("name", clientName, "version", "1.0.0"));
        JsonNode result = result("initialize", params);
        notify("notifications/initialized");
        return result;
    }

    /** {@code tools/list}; returns the result. */
    public JsonNode listTools() {
        return result("tools/list", Map.of());
    }

    /** {@code tools/call} of {@code tool}; returns the result, which may be a tool error. */
    public JsonNode call(String tool, Map<String, Object> arguments) {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("name", tool);
        params.put("arguments", arguments);
        return result("tools/call", params);
    }

    /**
     * How the client answers the server's requests for {@code method}: {@code answer} gets the request's
     * {@code params} (a missing node when there are none) and returns the {@code result}, or an
     * {@link ErrorAnswer} for a JSON-RPC error.
     */
    public void onRequest(String method, Function<JsonNode, Object> answer) {
        answers.put(method, answer);
    }

    /** The JSON document in a tool result: its one content item must be text. */
    public static JsonNode document(JsonNode result) {
        JsonNode content = result.path("content");
        if (content.size() != 1 || !content.get(0).path("type").asText().equals("text")) {
            throw new AssertionError("expected one text content item: " + result);
        }
        try {
            return MAPPER.readTree(content.get(0).path("text").asText());
        } catch (JsonProcessingException e) {
            throw new AssertionError("the text is not JSON: " + result, e);
        }
    }

    /** A request; returns the whole response with its id, {@code result} or {@code error}. */
    public JsonNode request(String method, Object params) {
        int id = nextId++;
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("jsonrpc", "2.0");
        message.put("id", id);
        message.put("method", method);
        message.put("params", params);
        send(write(message));
        long deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (true) {
            String line;
            try {
                line = unread.poll(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted while waiting for " + method, e);
            }
            if (line == null) {
                throw new AssertionError("no response to " + method + " within " + TIMEOUT.toSeconds() + " seconds");
            }
            JsonNode response = read(line);
            if (response.has("method") && response.has("id")) {
                answer(response); // a request from the server
            } else if (response.path("id").asInt(-1) == id) {
                return response;
            }
        }
    }

    /**
     * Waits for the server's next request for {@code method}, without sending one, and answers it as
     * {@link #onRequest} says; returns that request. Other requests from the server are answered too. For a test
     * whose answer ends the session, so that no request of its own waits for a response that never comes.
     */
    public JsonNode awaitRequest(String method) {
        long deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (true) {
            String line;
            try {
                line = unread.poll(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted while waiting for a " + method + " request", e);
            }
            if (line == null) {
                throw new AssertionError("no " + method + " request within " + TIMEOUT.toSeconds() + " seconds");
            }
            JsonNode message = read(line);
            if (message.has("method") && message.has("id")) {
                answer(message);
                if (message.path("method").asText().equals(method)) {
                    return message;
                }
            }
        }
    }

    /** Answers one request from the server, as {@link #onRequest} says, or with -32601 for an unknown method. */
    private void answer(JsonNode request) {
        String method = request.path("method").asText();
        Function<JsonNode, Object> answer = answers.get(method);
        Object value = answer == null ? new ErrorAnswer(-32601, "Method not found: " + method)
                : answer.apply(request.path("params"));
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("jsonrpc", "2.0");
        message.put("id", request.get("id"));
        if (value instanceof ErrorAnswer error) {
            message.put("error", Map.of("code", error.code(), "message", error.message()));
        } else {
            message.put("result", value);
        }
        send(write(message));
    }

    /** A notification: no id, no response. */
    public void notify(String method) {
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("jsonrpc", "2.0");
        message.put("method", method);
        send(write(message));
    }

    /** {@code line} and a newline, exactly as given. */
    public void send(String line) {
        try {
            toServer.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            toServer.flush();
        } catch (IOException e) {
            throw new UncheckedIOException("Could not write to the server", e);
        }
    }

    /**
     * Waits until the server's output has ended, for example after its process exited, so that {@link #lines()} holds
     * everything it wrote. Returns false when it has not ended within {@code timeout}.
     */
    public boolean awaitEndOfOutput(Duration timeout) throws InterruptedException {
        reader.join(timeout.toMillis());
        return !reader.isAlive();
    }

    /** Every line the server has written so far, without its newline. */
    public List<String> lines() {
        synchronized (lines) {
            return List.copyOf(lines);
        }
    }

    /** Closes the stream to the server, which ends the session, then the server, then the stream from it. */
    @Override
    public void close() {
        try {
            try {
                toServer.close();
                if (server != null) {
                    server.close();
                }
            } finally {
                fromServer.close();
            }
        } catch (Exception e) {
            throw new IllegalStateException("Could not close the MCP session", e);
        }
    }

    private JsonNode result(String method, Object params) {
        JsonNode response = request(method, params);
        if (!response.has("result")) {
            throw new AssertionError(method + " failed: " + response);
        }
        return response.path("result");
    }

    private void readLines() {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        try {
            int b;
            while ((b = fromServer.read()) != -1) {
                if (b == '\n') {
                    keep(line);
                } else {
                    line.write(b);
                }
            }
        } catch (IOException e) {
            // closed: the session is over
        }
        if (line.size() > 0) {
            keep(line); // output without a final newline is still seen
        }
    }

    private void keep(ByteArrayOutputStream line) {
        String text = line.toString(StandardCharsets.ISO_8859_1);
        line.reset();
        synchronized (lines) {
            lines.add(text);
        }
        unread.add(text);
    }

    private static String write(Object message) {
        try {
            return MAPPER.writeValueAsString(message);
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static JsonNode read(String line) {
        try {
            return MAPPER.readTree(line);
        } catch (JsonProcessingException e) {
            throw new AssertionError("the server wrote a line that is not JSON: " + line, e);
        }
    }
}
