package com.witnyx.core.feeds;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.StubHttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecurityTxtClientTest {

    private StubHttpServer server;
    private SecurityTxtClient client;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        client = new SecurityTxtClient(new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5)));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private URI url() {
        return server.baseUri().resolve("/.well-known/security.txt");
    }

    @Test
    void fetchesTheFile() throws FeedException {
        server.on("GET", "/.well-known/security.txt", 200, "Contact: mailto:a@example.com\n");

        assertThat(client.fetch(url(), Deadline.NONE)).isEqualTo("Contact: mailto:a@example.com\n");
    }

    @Test
    void aMissingFileIsAFeedException() {
        assertThatThrownBy(() -> client.fetch(url(), Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessage("HTTP 404 from 127.0.0.1");
    }

    @Test
    void asksForPlainText() throws FeedException {
        server.on("GET", "/.well-known/security.txt", 200, "Contact: mailto:a@example.com\n");

        client.fetch(url(), Deadline.NONE);

        assertThat(server.requests().getFirst().headers().get("Accept")).containsExactly("text/plain");
    }

    @Test
    void refusesAFileLargerThan32KiB() {
        server.on("GET", "/.well-known/security.txt", 200, "#".repeat(32 * 1024) + "\nContact: mailto:a@example.com\n");

        // The transport stops reading one buffer past the cap (Plan 4A ruling 7).
        assertThatThrownBy(() -> client.fetch(url(), Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 32 KiB");
    }

    @Test
    void acceptsAFileOfExactly32KiB() throws FeedException {
        String contact = "Contact: mailto:a@example.com\n";
        String file = "#".repeat(SecurityTxtClient.MAX_BYTES - contact.length()) + contact;
        server.on("GET", "/.well-known/security.txt", 200, file);

        assertThat(client.fetch(url(), Deadline.NONE)).hasSize(32 * 1024).endsWith(contact);
    }

    @Test
    void allowsHttpsAndPlainHttpOnlyOnThisMachine() {
        assertThatCode(() -> {
            SecurityTxtClient.requireAllowed(URI.create("https://example.com/.well-known/security.txt"));
            SecurityTxtClient.requireAllowed(URI.create("http://127.0.0.1:8080/.well-known/security.txt"));
            SecurityTxtClient.requireAllowed(URI.create("http://localhost/.well-known/security.txt"));
            SecurityTxtClient.requireAllowed(URI.create("http://[::1]:8080/.well-known/security.txt"));
        }).doesNotThrowAnyException();
    }

    @Test
    void refusesPlainHttpToAnotherHost() {
        assertThatThrownBy(() -> SecurityTxtClient.requireAllowed(URI.create("http://example.com/.well-known/security.txt")))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage())
                            .isEqualTo("security.txt URL must use https: http://example.com/.well-known/security.txt");
                    assertThat(e.hint()).isEqualTo("RFC 9116 requires security.txt to be served over HTTPS.");
                });
    }

    @Test
    void refusesRelativeUrlsAndOtherSchemes() {
        for (String url : new String[] {"security.txt", "ftp://example.com/security.txt", "file:///etc/passwd"}) {
            assertThatThrownBy(() -> SecurityTxtClient.requireAllowed(URI.create(url)))
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                        assertThat(e.getMessage()).isEqualTo("security.txt URL must be an absolute https URL: " + url);
                    });
        }
    }

    @Test
    void neverFollowsARedirect() {
        server.on("GET", "/.well-known/security.txt", 302, "",
                Map.of("Location", server.baseUri().resolve("/moved/security.txt").toString()));
        server.on("GET", "/moved/security.txt", 200, "Contact: mailto:a@example.com\n");

        assertThatThrownBy(() -> client.fetch(url(), Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessage("redirect not followed (HTTP 302)");
        assertThat(server.requests()).noneMatch(r -> r.path().equals("/moved/security.txt"));
    }

    @Test
    void refusesATransportThatFollowsRedirects() {
        HttpTransport following = HttpTransport.create("test", HttpClient.Redirect.NORMAL);

        assertThatThrownBy(() -> new SecurityTxtClient(following))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Redirect.NEVER");
        assertThatCode(() -> new SecurityTxtClient(HttpTransport.create("test", HttpClient.Redirect.NEVER)))
                .doesNotThrowAnyException();
    }

    private URI securityMdUrl() {
        return server.baseUri().resolve("/witnyx/.github/HEAD/SECURITY.md");
    }

    @Test
    void fetchesASecurityMd() throws FeedException {
        server.on("GET", "/witnyx/.github/HEAD/SECURITY.md", 200, "Email security@example.com\n");

        assertThat(client.fetchSecurityMd(securityMdUrl(), Deadline.NONE)).isEqualTo("Email security@example.com\n");
    }

    @Test
    void acceptsASecurityMdOfExactly64KiBAndRefusesALargerOne() throws FeedException {
        String contact = "Email security@example.com\n";
        server.on("GET", "/witnyx/.github/HEAD/SECURITY.md", 200,
                "#".repeat(SecurityTxtClient.MAX_SECURITY_MD_BYTES - contact.length()) + contact);
        assertThat(client.fetchSecurityMd(securityMdUrl(), Deadline.NONE)).hasSize(64 * 1024).endsWith(contact);

        server.on("GET", "/large/SECURITY.md", 200, "#".repeat(64 * 1024) + "\n" + contact);
        assertThatThrownBy(() -> client.fetchSecurityMd(server.baseUri().resolve("/large/SECURITY.md"), Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 64 KiB");
    }

    @Test
    void neverFollowsASecurityMdRedirect() {
        server.on("GET", "/witnyx/.github/HEAD/SECURITY.md", 301, "",
                Map.of("Location", server.baseUri().resolve("/moved/SECURITY.md").toString()));

        assertThatThrownBy(() -> client.fetchSecurityMd(securityMdUrl(), Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessage("redirect not followed (HTTP 301)");
        assertThat(server.requests()).noneMatch(r -> r.path().equals("/moved/SECURITY.md"));
    }

    @Test
    void aSecurityMdUrlFollowsTheSameRuleWithItsOwnWords() {
        assertThatCode(() -> {
            SecurityTxtClient.requireAllowedSecurityMd(URI.create("https://raw.githubusercontent.com/o/.github/HEAD/SECURITY.md"));
            SecurityTxtClient.requireAllowedSecurityMd(URI.create("http://127.0.0.1:8080/SECURITY.md"));
        }).doesNotThrowAnyException();
        assertThatThrownBy(() -> SecurityTxtClient.requireAllowedSecurityMd(URI.create("http://example.com/SECURITY.md")))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("SECURITY.md URL must use https: http://example.com/SECURITY.md");
                    assertThat(e.hint()).isEqualTo(SECURITY_MD_HINT);
                });
        assertThatThrownBy(() -> SecurityTxtClient.requireAllowedSecurityMd(URI.create("SECURITY.md")))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("SECURITY.md URL must be an absolute https URL: SECURITY.md");
                    assertThat(e.hint()).isEqualTo(SECURITY_MD_HINT);
                });
    }

    private static final String SECURITY_MD_HINT =
            "For example https://raw.githubusercontent.com/OWNER/.github/HEAD/SECURITY.md.";

    private static final String ADDRESS_ALONE =
            "The URL is written into every report, so give the public file's address alone.";

    /** The report names the URL as given: user info, a query or a fragment could put a token into it. */
    @Test
    void refusesAUrlWithUserInfoAQueryOrAFragmentAndNeverShowsThem() {
        Map<String, String> shownAs = Map.of(
                "https://user:s3cr3t@example.com/.well-known/security.txt", "https://example.com/.well-known/security.txt",
                "https://s3cr3t@example.com:8443/.well-known/security.txt", "https://example.com:8443/.well-known/security.txt",
                "https://example.com/.well-known/security.txt?token=s3cr3t", "https://example.com/.well-known/security.txt",
                "https://example.com/.well-known/security.txt#s3cr3t", "https://example.com/.well-known/security.txt",
                "https://example.com?token=s3cr3t", "https://example.com",
                "http://user:s3cr3t@127.0.0.1:8080/.well-known/security.txt", "http://127.0.0.1:8080/.well-known/security.txt");
        shownAs.forEach((url, shown) -> {
            assertThatThrownBy(() -> SecurityTxtClient.requireAllowed(URI.create(url)))
                    .as(url)
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                        assertThat(e.getMessage()).isEqualTo(
                                "security.txt URL must not contain a user name, password, query or fragment: " + shown);
                        assertThat(e.hint()).isEqualTo(ADDRESS_ALONE);
                    });
            assertThatThrownBy(() -> SecurityTxtClient.requireAllowedSecurityMd(URI.create(url)))
                    .as(url)
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                        assertThat(e.getMessage()).isEqualTo(
                                "SECURITY.md URL must not contain a user name, password, query or fragment: " + shown);
                        assertThat(e.hint()).isEqualTo(ADDRESS_ALONE);
                    });
        });
    }

    /** Every other refusal repeats the URL too, so it leaves out the same parts. */
    @Test
    void theOtherRefusalsDoNotShowUserInfoAQueryOrAFragmentEither() {
        Map<String, String> messages = new LinkedHashMap<>();
        messages.put("http://user:s3cr3t@example.com/SECURITY.md?token=s3cr3t#s3cr3t",
                "must use https: http://example.com/SECURITY.md");
        messages.put("SECURITY.md?token=s3cr3t", "must be an absolute https URL: SECURITY.md");
        messages.put("ftp://user:s3cr3t@example.com/SECURITY.md", "must be an absolute https URL: ftp://example.com/SECURITY.md");
        // Java parses no user info where the host has an underscore; the @ still marks it.
        messages.put("https://user:s3cr3t@ex_ample.com/SECURITY.md",
                "must be an absolute https URL: https://ex_ample.com/SECURITY.md");
        messages.put("https:user:s3cr3t@example.com/SECURITY.md", "must be an absolute https URL: https:");
        messages.put("mailto:security@example.com", "must be an absolute https URL: mailto:");
        messages.put("file:///etc/passwd", "must be an absolute https URL: file:///etc/passwd");
        messages.forEach((url, message) -> {
            assertThatThrownBy(() -> SecurityTxtClient.requireAllowedSecurityMd(URI.create(url)))
                    .as(url)
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.getMessage()).isEqualTo("SECURITY.md URL " + message);
                        assertThat(e.getMessage() + e.hint()).doesNotContain("s3cr3t");
                    });
            assertThatThrownBy(() -> SecurityTxtClient.requireAllowed(URI.create(url)))
                    .as(url)
                    .isInstanceOfSatisfying(WitnyxException.class,
                            e -> assertThat(e.getMessage()).isEqualTo("security.txt URL " + message));
        });
    }
}
