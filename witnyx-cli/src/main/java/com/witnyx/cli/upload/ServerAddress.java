package com.witnyx.cli.upload;

import com.witnyx.core.error.ErrorCode;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Map;

/**
 * The address of the server an upload goes to, from {@code --api-url} or else {@code WITNYX_API_URL}. There is no
 * default server. The address may hold a password, so it is never printed: every message names only the source.
 */
public final class ServerAddress {

    public static final String OPTION = "--api-url";
    public static final String VARIABLE = "WITNYX_API_URL";

    private static final String EXAMPLE = "https://witnyx.example.com";

    private ServerAddress() {
    }

    /**
     * The upload endpoint for the address. The option wins over the variable, and the variable is not read when the
     * option is given. White space around either is removed, and a blank option counts as not given.
     *
     * @throws UploadException {@code no_server} when neither is given; {@code bad_input} when the address breaks the
     *                         rule: https for any host, http only for a loopback host, no user information, query or
     *                         fragment, and an empty path or {@code /}
     */
    public static URI endpoint(String option, Map<String, String> variables) {
        String source = OPTION;
        String given = option == null ? "" : option.strip();
        if (given.isEmpty()) {
            source = VARIABLE;
            String variable = variables.get(VARIABLE);
            given = variable == null ? "" : variable.strip();
        }
        if (given.isEmpty()) {
            throw failure(UploadFailure.Reason.NO_SERVER, OPTION + " is not given and " + VARIABLE + " is not set",
                    "Give the address of your Witnyx server with " + OPTION + " or " + VARIABLE + ", for example "
                            + EXAMPLE + ". There is no default server, and nothing is sent without one.");
        }
        URI base;
        try {
            base = new URI(given);
        } catch (URISyntaxException e) {
            throw notAnAddress(source);
        }
        String scheme = base.getScheme() == null ? null : base.getScheme().toLowerCase(Locale.ROOT);
        boolean portOutOfRange = base.getPort() != -1 && (base.getPort() < 1 || base.getPort() > 65535);
        if ((!"http".equals(scheme) && !"https".equals(scheme)) || base.getHost() == null || portOutOfRange) {
            throw notAnAddress(source);
        }
        if (base.getRawUserInfo() != null) {
            throw badInput(source + " holds a user name or password",
                    "Leave them out: upload sends only the key in WITNYX_API_KEY, in a header.");
        }
        String path = base.getRawPath();
        if (!(path == null || path.isEmpty() || path.equals("/"))
                || base.getRawQuery() != null || base.getRawFragment() != null) {
            throw badInput(source + " has a path, a query or a fragment",
                    "Give only the scheme, host and port, for example " + EXAMPLE + ": upload adds /api/v1/deploys "
                            + "itself, so the server must answer at the root of its address.");
        }
        if ("http".equals(scheme) && !UploadClient.isLoopback(base.getHost())) {
            throw badInput(source + " uses http for a server that is not on this machine",
                    "Use https, so that the key and the SBOM never cross a network unencrypted. http is accepted "
                            + "only for an address on this machine, such as localhost, 127.0.0.1 or [::1].");
        }
        return UploadClient.endpoint(URI.create(scheme + "://" + base.getRawAuthority()));
    }

    private static UploadException notAnAddress(String source) {
        return badInput(source + " is not an http or https address with a host",
                "Give the address of your Witnyx server, for example " + EXAMPLE + ".");
    }

    private static UploadException badInput(String message, String hint) {
        return failure(UploadFailure.Reason.BAD_INPUT, message, hint);
    }

    private static UploadException failure(UploadFailure.Reason reason, String message, String hint) {
        return new UploadException(new UploadFailure(reason, ErrorCode.CONFIG, message, hint, false, null, null,
                null));
    }
}
