package com.witnyx.core.feeds;

import com.witnyx.core.feeds.PublicUrlCheck.Verdict;
import com.witnyx.core.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PublicUrlCheckTest {

    private static final URI URL = URI.create("https://security.example/.well-known/security.txt");
    private static final ProxySelector A_PROXY =
            ProxySelector.of(InetSocketAddress.createUnresolved("proxy.example", 3128));

    private final List<String> lookups = new ArrayList<>();

    /** A resolver that answers from the map, and records each lookup. */
    private HostResolver dns(Map<String, List<String>> answers) {
        return host -> {
            lookups.add(host);
            List<String> answer = answers.get(host);
            if (answer == null) {
                throw new UnknownHostException(host);
            }
            return answer.stream().map(InetAddress::ofLiteral).toList();
        };
    }

    private Verdict check(URI url, List<String> answer) throws FeedException {
        return new PublicUrlCheck(dns(Map.of(url.getHost(), answer)), HttpClient.Builder.NO_PROXY)
                .check(url, Deadline.NONE);
    }

    /** One row per block of Plan 4A ruling 8: an address inside, and the nearest ones outside where it matters. */
    @ParameterizedTest(name = "{0} public: {1}")
    @CsvSource({
            // 0.0.0.0/8
            "0.0.0.0, false", "0.255.255.255, false", "1.0.0.0, true",
            // 10.0.0.0/8
            "10.0.0.1, false", "9.255.255.255, true", "11.0.0.0, true",
            // 100.64.0.0/10
            "100.64.0.0, false", "100.127.255.255, false", "100.63.255.255, true", "100.128.0.0, true",
            // 127.0.0.0/8
            "127.0.0.1, false", "127.255.255.255, false", "128.0.0.0, true",
            // 169.254.0.0/16
            "169.254.169.254, false", "169.253.255.255, true", "169.255.0.0, true",
            // 172.16.0.0/12
            "172.16.0.0, false", "172.31.255.255, false", "172.15.255.255, true", "172.32.0.0, true",
            // 192.0.0.0/24 and 192.0.2.0/24
            "192.0.0.1, false", "192.0.2.1, false", "192.0.1.0, true", "192.0.3.0, true",
            // 192.168.0.0/16
            "192.168.0.1, false", "192.167.255.255, true", "192.169.0.0, true",
            // 198.18.0.0/15
            "198.18.0.0, false", "198.19.255.255, false", "198.17.255.255, true", "198.20.0.0, true",
            // 198.51.100.0/24
            "198.51.100.1, false", "198.51.99.255, true", "198.51.101.0, true",
            // 203.0.113.0/24
            "203.0.113.1, false", "203.0.112.255, true", "203.0.114.0, true",
            // 224.0.0.0/4 and 240.0.0.0/4 with 255.255.255.255
            "224.0.0.1, false", "239.255.255.255, false", "223.255.255.255, true",
            "240.0.0.0, false", "255.255.255.254, false", "255.255.255.255, false",
            // public IPv4
            "8.8.8.8, true", "93.184.216.34, true",
            // :: and ::1
            "::, false", "::1, false",
            // Teredo 2001::/32 and documentation 2001:db8::/32
            "2001::1, false", "2001:0:ffff:ffff::1, false", "2001:1::1, true",
            "2001:db8::1, false", "2001:db7:ffff::1, true", "2001:db9::1, true",
            // discard-only 100::/64 (RFC 6666)
            "100::1, false", "100::ffff:ffff:ffff:ffff, false", "100:0:0:1::1, true", "ff:ffff::1, true",
            // documentation 3fff::/20 (RFC 9637)
            "3fff::1, false", "3fff:fff:ffff::1, false", "3ffe:ffff::1, true", "3fff:1000::1, true",
            // fc00::/7
            "fc00::1, false", "fdff:ffff::1, false", "fbff::1, true",
            // fe80::/10 and the old site-local fec0::/10, which ends where ff00::/8 starts
            "fe80::1, false", "febf::1, false", "fec0::1, false", "feff::1, false", "fe7f::1, true",
            // ff00::/8
            "ff02::1, false", "ffff::1, false",
            // IPv4-compatible ::a.b.c.d
            "::10.0.0.1, false", "::127.0.0.1, false", "::8.8.8.8, true",
            // NAT64 64:ff9b::/96 and the local-use 64:ff9b:1::/48
            "64:ff9b::10.0.0.1, false", "64:ff9b::a9fe:a9fe, false", "64:ff9b::808:808, true",
            "64:ff9b:1::a00:1, false", "64:ff9b:1:ffff::a00:1, false", "64:ff9b:1::808:808, false",
            "64:ff9b:1:0:a:0:808:808, false", "64:ff9b:0:ffff::1, true", "64:ff9b:2::a00:1, true",
            // SIIT ::ffff:0:0:0/96
            "::ffff:0:808:808, false", "::ffff:0:a00:1, false", "::fffe:0:808:808, true", "::ffff:1:808:808, true",
            // 6to4 2002::/16
            "2002:a00:1::1, false", "2002:c0a8:101::, false", "2002:f000:1::1, false", "2002:808:808::1, true",
            // public IPv6
            "2606:4700:4700::1111, true", "2001:4860:4860::8888, true"})
    void judgesEveryBlock(String address, boolean isPublic) {
        assertThat(PublicUrlCheck.isPublic(InetAddress.ofLiteral(address))).isEqualTo(isPublic);
    }

    @Test
    void judgesAnIpv4MappedAddressByItsIpv4Part() throws UnknownHostException {
        // InetAddress.ofLiteral turns ::ffff:a.b.c.d into an Inet4Address; Java can still hold it as IPv6.
        byte[] mapped = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, 10, 0, 0, 1};
        byte[] mappedPublic = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, 8, 8, 8, 8};

        assertThat(PublicUrlCheck.isPublic(Inet6Address.getByAddress(null, mapped, 0))).isFalse();
        assertThat(PublicUrlCheck.isPublic(Inet6Address.getByAddress(null, mappedPublic, 0))).isTrue();
    }

    @Test
    void anHttpsUrlWhoseEveryAddressIsPublicMayBeFetched() throws FeedException {
        assertThat(check(URL, List.of("93.184.216.34", "2606:4700:4700::1111"))).isEqualTo(Verdict.PUBLIC);
        assertThat(lookups).containsExactly("security.example");
    }

    @Test
    void oneAddressThatIsNotPublicIsEnoughToRefuse() throws FeedException {
        assertThat(check(URL, List.of("93.184.216.34", "10.0.0.1"))).isEqualTo(Verdict.NOT_PUBLIC);
        assertThat(check(URL, List.of("fd00::1", "93.184.216.34"))).isEqualTo(Verdict.NOT_PUBLIC);
        assertThat(check(URL, List.of("93.184.216.34", "64:ff9b::a00:1"))).isEqualTo(Verdict.NOT_PUBLIC);
    }

    @Test
    void aFailedLookupIsAFeedException() {
        PublicUrlCheck check = new PublicUrlCheck(dns(Map.of()), HttpClient.Builder.NO_PROXY);
        PublicUrlCheck empty = new PublicUrlCheck(host -> List.of(), HttpClient.Builder.NO_PROXY);

        assertThatThrownBy(() -> check.check(URL, Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("Could not resolve security.example");
        assertThatThrownBy(() -> empty.check(URL, Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("Could not resolve security.example");
    }

    @Test
    void aSlowLookupIsCutOff() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-14T09:12:03Z"));
        PublicUrlCheck slow = new PublicUrlCheck(host -> {
            try {
                Thread.sleep(Duration.ofSeconds(10));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return List.of(InetAddress.ofLiteral("93.184.216.34"));
        }, HttpClient.Builder.NO_PROXY);
        long start = System.nanoTime();

        // This clock never moves, so the second left is waited in real time and the budget is never spent.
        assertThatThrownBy(() -> slow.check(URL, Deadline.after(Duration.ofSeconds(1), clock)))
                .isInstanceOf(FeedException.class)
                .hasMessage("Timed out resolving security.example");
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
    }

    @Test
    void doesNotLookUpOnceTheBudgetIsSpent() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-14T09:12:03Z"));
        Deadline deadline = Deadline.after(Duration.ofSeconds(1), clock);
        clock.advance(Duration.ofSeconds(1));
        PublicUrlCheck check = new PublicUrlCheck(dns(Map.of()), HttpClient.Builder.NO_PROXY);

        assertThatThrownBy(() -> check.check(URL, deadline)).hasMessage("time budget of 1 s exceeded");
        assertThat(lookups).isEmpty();
    }

    @Test
    void aUrlBehindAProxyIsNotLookedUp() throws FeedException {
        PublicUrlCheck check = new PublicUrlCheck(dns(Map.of("security.example", List.of("93.184.216.34"))), A_PROXY);

        // The proxy would resolve the host itself, so checking our own answer would prove nothing (ruling 8).
        assertThat(check.check(URL, Deadline.NONE)).isEqualTo(Verdict.PROXIED);
        assertThat(lookups).isEmpty();
    }

    @Test
    void plainHttpIsJudgedOnlyForALoopbackName() throws FeedException {
        URI http = URI.create("http://security.example/.well-known/security.txt");

        assertThat(check(http, List.of("93.184.216.34"))).isEqualTo(Verdict.NOT_PUBLIC);
        assertThat(lookups).isEmpty();
        // A loopback name goes on to the lookup, where the system's answer is never public.
        assertThat(check(URI.create("http://localhost:8080/.well-known/security.txt"), List.of("127.0.0.1")))
                .isEqualTo(Verdict.NOT_PUBLIC);
        assertThat(check(URI.create("http://[::1]:8080/.well-known/security.txt"), List.of("::1")))
                .isEqualTo(Verdict.NOT_PUBLIC);
        assertThat(lookups).containsExactly("localhost", "[::1]");
    }

    @Test
    void theSystemCheckUsesTheSystemResolver() throws Exception {
        // A literal is answered without DNS, and the default proxy settings never proxy 127.0.0.1.
        assertThat(PublicUrlCheck.system().check(URI.create("http://127.0.0.1:8080/.well-known/security.txt"),
                Deadline.NONE)).isEqualTo(Verdict.NOT_PUBLIC);
        assertThat(HostResolver.SYSTEM.resolve("[::1]")).containsExactly(InetAddress.ofLiteral("::1"));
    }
}
