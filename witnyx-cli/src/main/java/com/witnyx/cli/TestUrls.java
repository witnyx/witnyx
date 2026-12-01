package com.witnyx.cli;

import com.witnyx.cli.upload.UploadClient;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.net.URI;

/**
 * The hidden test URL options (Plan 4A ruling 2): {@code --osv-url}, {@code --kev-url}, {@code --euvd-url} and
 * {@code --eol-url} on {@code check}, and the last three on {@code cache update}. They exist so that tests can point
 * the CLI at {@code StubHttpServer}, which listens on loopback. Any other host would receive package IDs and
 * versions, or fill the shared cache that later runs and every {@code --offline} run trust, so it is refused.
 */
final class TestUrls {

    private TestUrls() {
    }

    /**
     * {@code url}, when its host is loopback: {@code localhost}, an address in 127.0.0.0/8, or ::1. The host is
     * never looked up, so another name is refused even when it resolves to loopback.
     *
     * @throws WitnyxException WX-CONFIG naming {@code option}, for any other host
     */
    static URI requireLoopback(String option, URI url) {
        if (!isLoopback(url.getHost())) {
            throw new WitnyxException(ErrorCode.CONFIG,
                    option + " accepts only a loopback address; it exists for tests.",
                    "Leave out " + option + "; without it Witnyx uses the public service.", false);
        }
        return url;
    }

    /** The URL given for {@code option}, after {@link #requireLoopback}; {@code standard} when none was given. */
    static URI orDefault(String option, URI given, URI standard) {
        return given == null ? standard : requireLoopback(option, given);
    }

    /**
     * Whether {@code host} is {@code localhost} in any letter case, or an IP address literal (IPv6 in brackets or
     * not) that is a loopback address. A literal is parsed, never resolved.
     */
    static boolean isLoopback(String host) {
        return UploadClient.isLoopback(host);
    }
}
