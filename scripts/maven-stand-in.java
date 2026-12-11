// Stand-ins for Maven Central and Google's mirror of it, for scripts/mvn-retry-maven.test.sh and
// scripts/central-month-count.test.sh. It serves the files under ROOT at http://127.0.0.1:PORT/mirror/ and at
// http://127.0.0.1:PORT/central/CASE/, with each file's Last-Modified, except that a file under /central/CASE/ whose
// path matches CASE's pattern gets HTTP 429 with no Retry-After, as Maven Central answered GitHub's runners in v0.4.2's
// first attempt (47359184053). CASE=PATTERN answers 429 to every request for such a file; CASE@N=PATTERN only to the
// first N requests for each such file, and serves it after that. A .sha1, .md5, .sha256 or .sha512 that ROOT lacks is
// computed from its file. It writes the port to PORT_FILE once it listens, logs each request as "STATUS PATH" to
// LOG_FILE, and runs until it is stopped.
//   java scripts/maven-stand-in.java ROOT PORT_FILE LOG_FILE [CASE=PATTERN | CASE@N=PATTERN]...
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

public class MavenStandIn {
    private static final Map<String, String> CHECKSUMS = Map.of(
            ".sha1", "SHA-1", ".md5", "MD5", ".sha256", "SHA-256", ".sha512", "SHA-512");
    // HTTP's date format, as in "Wed, 02 Dec 2026 08:25:59 GMT".
    private static final DateTimeFormatter HTTP_DATE =
            DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US).withZone(ZoneOffset.UTC);
    // How many requests each path has had, for the CASE@N rules.
    private static final Map<String, Integer> REQUESTS = new HashMap<>();

    // Which files of a case get HTTP 429, and to how many requests each: -1 is every request.
    private record Failure(Pattern pattern, int times) {}

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]).toRealPath();
        Path portFile = Path.of(args[1]);
        Path log = Path.of(args[2]);
        Map<String, Failure> failures = new HashMap<>();
        for (int i = 3; i < args.length; i++) {
            int equals = args[i].indexOf('=');
            String name = args[i].substring(0, equals);
            int at = name.indexOf('@');
            int times = at < 0 ? -1 : Integer.parseInt(name.substring(at + 1));
            failures.put(at < 0 ? name : name.substring(0, at),
                    new Failure(Pattern.compile(args[i].substring(equals + 1)), times));
        }
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.createContext("/", exchange -> {
            try (exchange) {
                answer(exchange, root, failures, log);
            }
        });
        server.start();
        Path partial = Path.of(portFile + ".partial");
        Files.writeString(partial, Integer.toString(server.getAddress().getPort()));
        Files.move(partial, portFile, StandardCopyOption.ATOMIC_MOVE);
    }

    private static void answer(HttpExchange exchange, Path root, Map<String, Failure> failures, Path log)
            throws IOException {
        String path = exchange.getRequestURI().getPath();
        String file = null;
        Failure failure = null;
        if (path.startsWith("/mirror/")) {
            file = path.substring("/mirror/".length());
        } else if (path.startsWith("/central/")) {
            String rest = path.substring("/central/".length());
            int slash = rest.indexOf('/');
            if (slash > 0) {
                failure = failures.get(rest.substring(0, slash));
                file = rest.substring(slash + 1);
            }
        }
        int status;
        byte[] body;
        if (file != null && failure != null && failure.pattern().matcher(file).find() && fails(path, failure)) {
            status = 429;
            body = "Too Many Requests".getBytes(StandardCharsets.US_ASCII);
        } else {
            body = file == null ? null : read(root, file);
            status = body == null ? 404 : 200;
            if (body == null) {
                body = "Not Found".getBytes(StandardCharsets.US_ASCII);
            } else {
                Path served = root.resolve(file).normalize();
                if (Files.isRegularFile(served)) {
                    FileTime modified = Files.getLastModifiedTime(served);
                    exchange.getResponseHeaders().set("Last-Modified", HTTP_DATE.format(modified.toInstant()));
                }
            }
        }
        synchronized (MavenStandIn.class) {
            Files.writeString(log, status + " " + path + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        }
        boolean head = "HEAD".equals(exchange.getRequestMethod());
        exchange.sendResponseHeaders(status, head ? -1 : body.length);
        if (!head) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }
    }

    // Whether this request for PATH gets HTTP 429 under FAILURE: always, or while PATH has had fewer than N requests.
    private static boolean fails(String path, Failure failure) {
        if (failure.times() < 0) {
            return true;
        }
        synchronized (REQUESTS) {
            int before = REQUESTS.merge(path, 1, Integer::sum) - 1;
            return before < failure.times();
        }
    }

    // The file's bytes, its checksum when ROOT has the file but not the checksum, or null.
    private static byte[] read(Path root, String file) throws IOException {
        Path target = root.resolve(file).normalize();
        if (!target.startsWith(root)) {
            return null;
        }
        if (Files.isRegularFile(target)) {
            return Files.readAllBytes(target);
        }
        for (Map.Entry<String, String> checksum : CHECKSUMS.entrySet()) {
            Path base = Path.of(target.toString().replaceFirst(Pattern.quote(checksum.getKey()) + "$", ""));
            if (!base.equals(target) && Files.isRegularFile(base)) {
                try {
                    byte[] digest = MessageDigest.getInstance(checksum.getValue()).digest(Files.readAllBytes(base));
                    return HexFormat.of().formatHex(digest).getBytes(StandardCharsets.US_ASCII);
                } catch (java.security.NoSuchAlgorithmException e) {
                    throw new IOException(e);
                }
            }
        }
        return null;
    }
}
