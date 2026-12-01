package com.witnyx.core.testing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

/** A tiny HTTP server for tests: canned responses per "METHOD path", every request recorded. */
public final class StubHttpServer implements AutoCloseable {

    public record Recorded(String method, String path, String body, Map<String, List<String>> headers) {
    }

    private record Response(int status, String body, Map<String, String> headers, Duration delay) {
    }

    private final HttpServer server;
    private final Map<String, Deque<Response>> routes = new ConcurrentHashMap<>();
    private final List<Recorded> requests = new CopyOnWriteArrayList<>();

    private StubHttpServer(HttpServer server) {
        this.server = server;
    }

    public static StubHttpServer start() throws IOException {
        HttpServer httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        StubHttpServer stub = new StubHttpServer(httpServer);
        httpServer.createContext("/", stub::handle);
        httpServer.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        httpServer.start();
        return stub;
    }

    public URI baseUri() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    public StubHttpServer on(String method, String path, int status, String body) {
        return on(method, path, status, body, Map.of());
    }

    /** Queue a response. Responses for the same route are served in order; the last one repeats. */
    public StubHttpServer on(String method, String path, int status, String body, Map<String, String> headers) {
        return queue(method, path, new Response(status, body, headers, Duration.ZERO));
    }

    /**
     * Queue a response that is sent only after {@code delay}, for tests of slow servers. Each request runs on its own
     * virtual thread, so a delayed answer holds up no other request.
     */
    public StubHttpServer onDelayed(String method, String path, Duration delay, int status, String body) {
        return queue(method, path, new Response(status, body, Map.of(), delay));
    }

    private StubHttpServer queue(String method, String path, Response response) {
        routes.computeIfAbsent(method + " " + path, k -> new ConcurrentLinkedDeque<>()).add(response);
        return this;
    }

    public List<Recorded> requests() {
        return List.copyOf(requests);
    }

    private void handle(HttpExchange exchange) throws IOException {
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String path = exchange.getRequestURI().getPath();
        requests.add(new Recorded(exchange.getRequestMethod(), path, body, Map.copyOf(exchange.getRequestHeaders())));

        Deque<Response> queue = routes.get(exchange.getRequestMethod() + " " + path);
        Response response;
        if (queue == null || queue.isEmpty()) {
            response = new Response(404, "{\"error\":\"no stub for " + path + "\"}", Map.of(), Duration.ZERO);
        } else {
            response = queue.size() > 1 ? queue.poll() : queue.peek();
        }

        if (!response.delay().isZero()) {
            try {
                Thread.sleep(response.delay());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                exchange.close();
                return;
            }
        }
        byte[] bytes = response.body().getBytes(StandardCharsets.UTF_8);
        response.headers().forEach((name, value) -> exchange.getResponseHeaders().add(name, value));
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(response.status(), bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        }
        exchange.close();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
