package com.witnyx.cli;

import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import picocli.CommandLine;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;

/**
 * Runs CLI commands in tests. The four feeds are a loopback stub, the cache and the repository are inside the
 * test's folder, and each run gets the {@link Environment} the test chooses, so neither the network nor the
 * developer's terminal or variables can change a result.
 */
final class CliHarness implements AutoCloseable {

    /** What one run returned, and what it printed on standard output and standard error. */
    record Run(int exitCode, String out, String err) {
    }

    private final Path dir;
    private final StubHttpServer server;

    /**
     * Starts a stub with the routes {@code CheckCommandTest} uses: OSV answers Log4Shell for the first package,
     * and CISA KEV, ENISA and endoflife.date serve their samples.
     */
    CliHarness(Path dir) {
        this.dir = dir;
        try {
            server = StubHttpServer.start();
        } catch (IOException e) {
            throw new UncheckedIOException("Could not start the stub feed server", e);
        }
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/euvd.json", 200, euvdDump());
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));
    }

    /** The test's folder; {@link #checkArgs} uses it as the repository. */
    Path dir() {
        return dir;
    }

    Path cacheDir() {
        return dir.resolve("cache");
    }

    StubHttpServer server() {
        return server;
    }

    /**
     * {@code args}, then the four feed URLs, the cache and {@code --repo-dir dir}. picocli refuses an option given
     * twice, so a test that needs another repository builds its own arguments.
     */
    String[] checkArgs(String... args) {
        return concat(args,
                "--osv-url", server.baseUri().toString(),
                "--kev-url", server.baseUri().resolve("/kev.json").toString(),
                "--euvd-url", server.baseUri().resolve("/euvd.json").toString(),
                "--eol-url", server.baseUri().resolve("/eol.json").toString(),
                "--cache-dir", cacheDir().toString(),
                "--repo-dir", dir.toString());
    }

    /** {@code args}, then the three cached feeds' URLs and the cache. */
    String[] cacheArgs(String... args) {
        return concat(args,
                "--kev-url", server.baseUri().resolve("/kev.json").toString(),
                "--euvd-url", server.baseUri().resolve("/euvd.json").toString(),
                "--eol-url", server.baseUri().resolve("/eol.json").toString(),
                "--cache-dir", cacheDir().toString());
    }

    /** Runs {@code args} with {@link #plain()}. */
    Run run(String... args) {
        return run(plain(), args);
    }

    /**
     * Runs {@code args} through {@link Main#commandLine(Environment)} with fresh writers. An environment's standard
     * input can be read once, so a test that runs twice with standard input builds two environments.
     */
    Run run(Environment environment, String... args) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        PrintWriter outWriter = new PrintWriter(out);
        PrintWriter errWriter = new PrintWriter(err);
        CommandLine cmd = Main.commandLine(environment);
        cmd.setOut(outWriter);
        cmd.setErr(errWriter);
        int exitCode = cmd.execute(args);
        outWriter.flush();
        errWriter.flush();
        return new Run(exitCode, out.toString(), err.toString());
    }

    /** No variables, not interactive, UTF-8, empty standard input: the plain style, whatever runs the tests. */
    static Environment plain() {
        return env(Map.of());
    }

    /** Like {@link #plain()}, with these variables. */
    static Environment env(Map<String, String> variables) {
        return new Environment(variables, false, "UTF-8");
    }

    /** Like {@link #env(Map)}, with {@code stdin} as standard input, encoded as UTF-8. */
    static Environment env(Map<String, String> variables, String stdin) {
        return new Environment(variables, false, "UTF-8",
                new ByteArrayInputStream(stdin.getBytes(StandardCharsets.UTF_8)));
    }

    /** Like {@link #env(Map)}, with {@code stdin} as standard input: for a stream that is slow or never ends. */
    static Environment env(Map<String, String> variables, InputStream stdin) {
        return new Environment(variables, false, "UTF-8", stdin);
    }

    @Override
    public void close() {
        server.close();
    }

    private static String[] concat(String[] first, String... second) {
        String[] all = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, all, first.length, second.length);
        return all;
    }

    /** A dump that passes the 1,000-entry floor: Log4Shell plus 999 synthetic entries. */
    private static String euvdDump() {
        StringBuilder json = new StringBuilder(
                "[{\"cveId\":\"CVE-2021-44228\",\"euvdId\":\"EUVD-2021-34768\",\"dateAdded\":\"2021-12-10\",\"sources\":[\"cisa_kev\"]}");
        for (int i = 1; i < 1000; i++) {
            json.append(",{\"cveId\":\"CVE-2000-").append(String.format("%04d", i))
                    .append("\",\"euvdId\":\"EUVD-2000-").append(i).append("\",\"sources\":[\"cisa_kev\"]}");
        }
        return json.append(']').toString();
    }
}
