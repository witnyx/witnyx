package com.witnyx.core.feeds;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;

import java.net.URI;
import java.util.Locale;

/**
 * Fetches the security.txt URL, or the SECURITY.md URL, the user gave (spec §7.4, §15). It is a plain GET with the
 * usual User-Agent and {@code Accept: text/plain}: nothing about the user, the SBOM or the repository is sent.
 * Redirects are never followed, so an allowed URL cannot lead the request to another host; a 3xx answer is a
 * {@link FeedException}. At most {@link #MAX_BYTES} of a security.txt (Plan 4A ruling 7) and
 * {@link #MAX_SECURITY_MD_BYTES} of a SECURITY.md are read.
 */
public final class SecurityTxtClient {

    /** The largest security.txt accepted, fetched or (in DisclosureCheck) read from the repository. */
    public static final int MAX_BYTES = 32 * 1024;
    /** The largest SECURITY.md fetched: the most of a repository SECURITY.md that is read. */
    public static final int MAX_SECURITY_MD_BYTES = 64 * 1024;

    private final HttpTransport http;

    /** @param http a transport whose client never follows redirects ({@code HttpClient.Redirect.NEVER}) */
    public SecurityTxtClient(HttpTransport http) {
        if (http.followsRedirects()) {
            throw new IllegalArgumentException("security.txt is fetched without following redirects; "
                    + "use a transport built with HttpClient.Redirect.NEVER");
        }
        this.http = http;
    }

    /** The file's text. Any HTTP or network failure, or a body over {@link #MAX_BYTES}, is a {@link FeedException}. */
    public String fetch(URI url, Deadline deadline) throws FeedException {
        return http.get(url, deadline, HttpTransport.TEXT, MAX_BYTES);
    }

    /**
     * The text of the SECURITY.md that applies when the repository has none of its own, such as the owner's default
     * in its {@code .github} repository. Any HTTP or network failure, or a body over {@link #MAX_SECURITY_MD_BYTES},
     * is a {@link FeedException}.
     */
    public String fetchSecurityMd(URI url, Deadline deadline) throws FeedException {
        return http.get(url, deadline, HttpTransport.TEXT, MAX_SECURITY_MD_BYTES);
    }

    /**
     * RFC 9116 requires HTTPS. Plain HTTP is allowed only on this machine, for tests and local previews. The rule is
     * {@link ConfigLoader#isAllowedSecurityTxtUrl}, shared with the config file; this method only words the error.
     */
    public static void requireAllowed(URI url) {
        if (ConfigLoader.isAllowedSecurityTxtUrl(url)) {
            return;
        }
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        if (url.isAbsolute() && url.getHost() != null && scheme.equals("http")) {
            throw new WitnyxException(ErrorCode.CONFIG, "security.txt URL must use https: " + url,
                    "RFC 9116 requires security.txt to be served over HTTPS.", false);
        }
        throw new WitnyxException(ErrorCode.CONFIG, "security.txt URL must be an absolute https URL: " + url,
                "For example https://example.com/.well-known/security.txt.", false);
    }

    /** As {@link #requireAllowed}, the same rule, for a SECURITY.md URL. */
    public static void requireAllowedSecurityMd(URI url) {
        if (ConfigLoader.isAllowedSecurityTxtUrl(url)) {
            return;
        }
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        String hint = "For example https://raw.githubusercontent.com/OWNER/.github/HEAD/SECURITY.md.";
        if (url.isAbsolute() && url.getHost() != null && scheme.equals("http")) {
            throw new WitnyxException(ErrorCode.CONFIG, "SECURITY.md URL must use https: " + url, hint, false);
        }
        throw new WitnyxException(ErrorCode.CONFIG, "SECURITY.md URL must be an absolute https URL: " + url, hint,
                false);
    }
}
