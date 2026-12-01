package com.witnyx.core.feeds;

import java.net.InetAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;

/**
 * Whether a security.txt URL from the config file may be fetched (spec §15, Plan 4A ruling 8). The config file is
 * repository content, which a pull request can change. Its URL is fetched only when it uses https, no proxy stands in
 * the way, and every address its host resolves to is public. Otherwise a pull request could make CI send requests to
 * internal hosts and read their reachability from the report.
 *
 * <p>The rules have no switch. Only the facts come from outside: the DNS answer ({@link HostResolver}) and the proxy
 * settings ({@link ProxySelector}). A test that needs a fetch makes DNS answer a public address, as a public host
 * would. Residual risk: DNS can answer differently between this lookup and HttpClient's own (DNS rebinding). Only
 * https reaches a public host, so what remains is a reachability signal.
 */
public final class PublicUrlCheck {

    /** The check's answer. */
    public enum Verdict {
        /** Every address is public, and no proxy is in the way: the URL may be fetched. */
        PUBLIC,
        /** Plain http to a host that is not a loopback name, or an address that is not public. */
        NOT_PUBLIC,
        /** A proxy would reach the host and resolve its name itself, so its addresses cannot be checked. */
        PROXIED
    }

    /** The longest wait for the DNS lookup, within the run's budget. */
    static final Duration DNS_TIMEOUT = Duration.ofSeconds(10);

    /** The host names that {@code ConfigLoader} allows with plain http. */
    private static final Set<String> LOOPBACK_NAMES = Set.of("localhost", "127.0.0.1", "[::1]");

    /** The IPv6 forms that carry an IPv4 address, judged by that address (Plan 4A ruling 8). */
    private static final List<Embedded> EMBEDDED_IPV4 = List.of(
            new Embedded(Block.of("::ffff:0:0/96"), 12),  // IPv4-mapped
            new Embedded(Block.of("::/96"), 12),          // IPv4-compatible; :: and ::1 are judged as 0.0.0.0/8
            new Embedded(Block.of("64:ff9b::/96"), 12),   // NAT64
            new Embedded(Block.of("2002::/16"), 2));      // 6to4: 2002:aabb:ccdd::/48 reaches aa.bb.cc.dd

    /** The blocks that are not public (Plan 4A ruling 8). Every other address is public. */
    private static final List<Block> NOT_PUBLIC = Stream.of(
            // IPv4
            "0.0.0.0/8",        // "this network"
            "10.0.0.0/8",       // private
            "100.64.0.0/10",    // carrier-grade NAT
            "127.0.0.0/8",      // loopback
            "169.254.0.0/16",   // link-local, which holds cloud metadata services
            "172.16.0.0/12",    // private
            "192.0.0.0/24",     // IETF protocol assignments
            "192.0.2.0/24",     // documentation
            "192.168.0.0/16",   // private
            "198.18.0.0/15",    // benchmarking
            "198.51.100.0/24",  // documentation
            "203.0.113.0/24",   // documentation
            "224.0.0.0/4",      // multicast
            "240.0.0.0/4",      // reserved, which holds the broadcast address 255.255.255.255
            // IPv6
            "::/128",           // unspecified
            "::1/128",          // loopback
            "100::/64",         // discard-only (RFC 6666)
            "2001::/32",        // Teredo
            "2001:db8::/32",    // documentation
            "3fff::/20",        // documentation (RFC 9637)
            "fc00::/7",         // unique local
            "fe80::/10",        // link-local
            "64:ff9b:1::/48",   // NAT64 for local use: RFC 8215 lets the IPv4 address sit at any RFC 6052 position
            "::ffff:0:0:0/96",  // SIIT (RFC 2765)
            "fec0::/10",        // site-local (deprecated)
            "ff00::/8")         // multicast
            .map(Block::of)
            .toList();

    private final HostResolver resolver;
    private final ProxySelector proxies;

    /**
     * @param resolver looks up every address of the URL's host
     * @param proxies  the proxy settings the HttpClient follows; null means no proxy
     */
    public PublicUrlCheck(HostResolver resolver, ProxySelector proxies) {
        this.resolver = Objects.requireNonNull(resolver, "resolver");
        this.proxies = proxies;
    }

    /** The system's DNS and the JVM's proxy settings, which the HttpClient of {@link HttpTransport#create} follows. */
    public static PublicUrlCheck system() {
        return new PublicUrlCheck(HostResolver.SYSTEM, ProxySelector.getDefault());
    }

    /**
     * Decides about {@code url} in this order: the scheme, the proxy, then every address of the host. Plain http
     * passes the scheme rule only for {@code localhost}, {@code 127.0.0.1} and {@code [::1]}, the names ConfigLoader
     * allows it for. The system resolver answers loopback addresses for them, which are never public, so plain http
     * is never fetched in production. A failed or slow lookup is a {@link FeedException}, like a failed download.
     */
    public Verdict check(URI url, Deadline deadline) throws FeedException {
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        String host = url.getHost() == null ? "" : url.getHost().toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !(scheme.equals("http") && LOOPBACK_NAMES.contains(host))) {
            return Verdict.NOT_PUBLIC;
        }
        if (proxied(url)) {
            return Verdict.PROXIED;
        }
        for (InetAddress address : resolve(url, deadline)) {
            if (!isPublic(address)) {
                return Verdict.NOT_PUBLIC;
            }
        }
        return Verdict.PUBLIC;
    }

    /**
     * Whether {@code address} is public: it lies in none of the {@link #NOT_PUBLIC} blocks. An IPv6 address that
     * carries an IPv4 address ({@link #EMBEDDED_IPV4}) is judged by that IPv4 address alone.
     */
    public static boolean isPublic(InetAddress address) {
        byte[] bytes = address.getAddress();
        for (Embedded form : EMBEDDED_IPV4) {
            if (form.block().contains(bytes)) {
                return isPublic(ipv4(Arrays.copyOfRange(bytes, form.offset(), form.offset() + 4)));
            }
        }
        return NOT_PUBLIC.stream().noneMatch(block -> block.contains(bytes));
    }

    /** Whether the proxy settings name a proxy for {@code url}. */
    private boolean proxied(URI url) {
        if (proxies == null) {
            return false;
        }
        List<Proxy> chosen = proxies.select(url);
        return chosen != null && chosen.stream().anyMatch(p -> p.type() != Proxy.Type.DIRECT);
    }

    /** Every address of the URL's host, within the run's time budget. A failed lookup is a FeedException. */
    private List<InetAddress> resolve(URI url, Deadline deadline) throws FeedException {
        String host = url.getHost();
        Duration wait = deadline.remaining(DNS_TIMEOUT);
        if (wait.isZero()) {
            throw new FeedException(url, deadline.exceededMessage(), false, null);
        }
        FutureTask<List<InetAddress>> lookup = new FutureTask<>(() -> resolver.resolve(host));
        Thread.ofVirtual().start(lookup);
        List<InetAddress> addresses;
        try {
            addresses = lookup.get(wait.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            lookup.cancel(true);
            throw new FeedException(url, deadline.expired() ? deadline.exceededMessage() : "Timed out resolving " + host,
                    false, null);
        } catch (ExecutionException e) {
            throw new FeedException(url, "Could not resolve " + host, false, null);
        } catch (InterruptedException e) {
            lookup.cancel(true);
            Thread.currentThread().interrupt();
            throw new FeedException(url, "Interrupted", false, null);
        }
        if (addresses == null || addresses.isEmpty()) {
            throw new FeedException(url, "Could not resolve " + host, false, null);
        }
        return addresses;
    }

    private static InetAddress ipv4(byte[] four) {
        try {
            return InetAddress.getByAddress(four);
        } catch (UnknownHostException e) {
            throw new IllegalStateException("four bytes are always an IPv4 address", e);
        }
    }

    /** An address block: its first address, and how many leading bits every address in it shares. */
    private record Block(byte[] prefix, int bits) {

        /** A block written as "address/bits", for example "198.18.0.0/15" or "fc00::/7". */
        static Block of(String cidr) {
            int slash = cidr.indexOf('/');
            String literal = cidr.substring(0, slash);
            byte[] prefix = InetAddress.ofLiteral(literal).getAddress();
            if (literal.contains(":") && prefix.length == 4) {
                // Java turns an IPv4-mapped literal (::ffff:a.b.c.d) into the IPv4 address; keep its IPv6 bytes.
                byte[] mapped = new byte[16];
                mapped[10] = (byte) 0xFF;
                mapped[11] = (byte) 0xFF;
                System.arraycopy(prefix, 0, mapped, 12, 4);
                prefix = mapped;
            }
            return new Block(prefix, Integer.parseInt(cidr.substring(slash + 1)));
        }

        /** Whether {@code address}, of the same family, starts with this block's {@code bits} bits. */
        boolean contains(byte[] address) {
            if (address.length != prefix.length) {
                return false;
            }
            int whole = bits / 8;
            for (int i = 0; i < whole; i++) {
                if (address[i] != prefix[i]) {
                    return false;
                }
            }
            int rest = bits % 8;
            int mask = (0xFF << (8 - rest)) & 0xFF;
            return rest == 0 || (address[whole] & mask) == (prefix[whole] & mask);
        }
    }

    /** An IPv6 block whose addresses carry an IPv4 address in the four bytes from {@code offset}. */
    private record Embedded(Block block, int offset) {
    }
}
