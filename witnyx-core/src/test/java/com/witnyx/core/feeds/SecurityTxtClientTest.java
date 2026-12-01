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
}
