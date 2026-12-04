package com.witnyx.cli.upload;

import com.witnyx.cli.upload.UploadFailure.Reason;
import com.witnyx.core.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

class ServerAddressTest {

    record Text(String message, String hint) {
    }

    /** The four bad_input rows of "How it works"; the message follows "--api-url ". */
    private static final Map<String, Text> TEXTS = Map.of(
            "address", new Text("is not an http or https address with a host",
                    "Give the address of your Witnyx server, for example https://witnyx.example.com."),
            "user", new Text("holds a user name or password",
                    "Leave them out: upload sends only the key in WITNYX_API_KEY, in a header."),
            "path", new Text("has a path, a query or a fragment",
                    "Give only the scheme, host and port, for example https://witnyx.example.com: upload adds "
                            + "/api/v1/deploys itself, so the server must answer at the root of its address."),
            "http", new Text("uses http for a server that is not on this machine",
                    "Use https, so that the key and the SBOM never cross a network unencrypted. http is accepted "
                            + "only for an address on this machine, such as localhost, 127.0.0.1 or [::1]."));

    @ParameterizedTest
    @CsvSource({
            "https://witnyx.example.com,       https://witnyx.example.com/api/v1/deploys",
            "https://witnyx.example.com/,      https://witnyx.example.com/api/v1/deploys",
            "HTTPS://witnyx.example.com:8443,  https://witnyx.example.com:8443/api/v1/deploys",
            "https://witnyx.example.com:65535,  https://witnyx.example.com:65535/api/v1/deploys",
            "https://10.0.0.5,                 https://10.0.0.5/api/v1/deploys",
            "http://127.0.0.1:8080,            http://127.0.0.1:8080/api/v1/deploys",
            "http://127.9.9.9,                 http://127.9.9.9/api/v1/deploys",
            "http://LOCALHOST:8080/,           http://LOCALHOST:8080/api/v1/deploys",
            "http://[::1]:8080,                http://[::1]:8080/api/v1/deploys"})
    void acceptsHttpsAnywhereAndHttpOnThisMachine(String given, String endpoint) {
        assertThat(ServerAddress.endpoint(given, Map.of())).hasToString(endpoint);
    }

    @ParameterizedTest
    @CsvSource({
            "http://server.example.com,                  http",
            "http://10.0.0.5:8080,                       http",
            "http://localhost.example.com,               http",
            "http://127.0.0.1.nip.io,                    http",
            "http://[fe80::1],                           http",
            "https://user:s3cret@server.example.com,     user",
            "http://user@127.0.0.1:8080,                 user",
            "https://server.example.com/prefix,          path",
            "https://server.example.com/api/v1/deploys,  path",
            "https://server.example.com/?q=1,            path",
            "https://server.example.com/#top,            path",
            "ftp://server.example.com,                   address",
            "server.example.com,                         address",
            "https://,                                   address",
            "::not a url::,                              address",
            "https://under_score.example,                address",
            "https://server.example.com:65536,           address",
            "https://server.example.com:99999,           address",
            "https://server.example.com:0,               address",
            "http://127.0.0.1:99999,                     address"})
    void refusesWhatBreaksTheRule(String given, String kind) {
        UploadFailure failure = catchThrowableOfType(UploadException.class,
                () -> ServerAddress.endpoint(given, Map.of())).failure();
        assertThat(failure).isEqualTo(new UploadFailure(Reason.BAD_INPUT, ErrorCode.CONFIG,
                "--api-url " + TEXTS.get(kind).message(), TEXTS.get(kind).hint(), false, null, null, null));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "  "})
    void theVariableIsUsedWhenTheOptionIsMissingOrBlank(String option) {
        assertThat(ServerAddress.endpoint(option, Map.of("WITNYX_API_URL", " https://witnyx.example.com\n")))
                .hasToString("https://witnyx.example.com/api/v1/deploys");
    }

    @Test
    void theOptionWinsOverTheVariable() {
        // The option is stripped too; the variable would be refused, which shows it is not read.
        assertThat(ServerAddress.endpoint(" https://a.example.com ",
                Map.of("WITNYX_API_URL", "http://user:s3cret@b.example.com")))
                .hasToString("https://a.example.com/api/v1/deploys");
    }

    @Test
    void aRefusedVariableIsNamedAsTheVariable() {
        UploadFailure failure = catchThrowableOfType(UploadException.class,
                () -> ServerAddress.endpoint(null, Map.of("WITNYX_API_URL", "http://server.example.com"))).failure();
        assertThat(failure.message()).isEqualTo("WITNYX_API_URL uses http for a server that is not on this machine");
    }

    static Stream<Arguments> neither() {
        return Stream.of(
                Arguments.of(null, Map.of()),
                Arguments.of("", Map.of("WITNYX_API_URL", "  ")));
    }

    @ParameterizedTest
    @MethodSource("neither")
    void withNeitherThereIsNoServer(String option, Map<String, String> variables) {
        UploadFailure failure = catchThrowableOfType(UploadException.class,
                () -> ServerAddress.endpoint(option, variables)).failure();
        assertThat(failure).isEqualTo(new UploadFailure(Reason.NO_SERVER, ErrorCode.CONFIG,
                "--api-url is not given and WITNYX_API_URL is not set",
                "Give the address of your Witnyx server with --api-url or WITNYX_API_URL, for example "
                        + "https://witnyx.example.com. There is no default server, and nothing is sent without one.",
                false, null, null, null));
    }
}
