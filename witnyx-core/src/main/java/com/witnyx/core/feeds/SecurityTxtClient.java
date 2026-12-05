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
     * RFC 9116 requires HTTPS. Plain HTTP is allowed only on this machine, for tests and local previews. The URL may
     * hold nothing but the address, as it is written into the report. The rule is
     * {@link ConfigLoader#isAllowedSecurityTxtUrl}, shared with the config file; this method only words the error,
     * which shows the URL without its user info, query and fragment.
     */
    public static void requireAllowed(URI url) {
        if (ConfigLoader.isAllowedSecurityTxtUrl(url)) {
            return;
        }
        if (ConfigLoader.usesAllowedSchemeAndHost(url)) {
            throw new WitnyxException(ErrorCode.CONFIG, "security.txt URL must not contain a user name, password, "
                    + "query or fragment: " + shown(url), MORE_THAN_AN_ADDRESS, false);
        }
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        if (url.isAbsolute() && url.getHost() != null && scheme.equals("http")) {
            throw new WitnyxException(ErrorCode.CONFIG, "security.txt URL must use https: " + shown(url),
                    "RFC 9116 requires security.txt to be served over HTTPS.", false);
        }
        throw new WitnyxException(ErrorCode.CONFIG, "security.txt URL must be an absolute https URL: " + shown(url),
                "For example https://example.com/.well-known/security.txt.", false);
    }

    /** As {@link #requireAllowed}, the same rule, for a SECURITY.md URL. */
    public static void requireAllowedSecurityMd(URI url) {
        if (ConfigLoader.isAllowedSecurityTxtUrl(url)) {
            return;
        }
        if (ConfigLoader.usesAllowedSchemeAndHost(url)) {
            throw new WitnyxException(ErrorCode.CONFIG, "SECURITY.md URL must not contain a user name, password, "
                    + "query or fragment: " + shown(url), MORE_THAN_AN_ADDRESS, false);
        }
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        String hint = "For example https://raw.githubusercontent.com/OWNER/.github/HEAD/SECURITY.md.";
        if (url.isAbsolute() && url.getHost() != null && scheme.equals("http")) {
            throw new WitnyxException(ErrorCode.CONFIG, "SECURITY.md URL must use https: " + shown(url), hint, false);
        }
        throw new WitnyxException(ErrorCode.CONFIG, "SECURITY.md URL must be an absolute https URL: " + shown(url),
                hint, false);
    }

    private static final String MORE_THAN_AN_ADDRESS =
            "The URL is written into every report, so give the public file's address alone.";

    /**
     * The URL as an error may show it. User info, a query or a fragment may hold a secret, and an error reaches the
     * terminal, CI logs and an agent, so a URL with any of them shows only its scheme, host, port and path. User info
     * counts wherever an {@code @} stands in the authority, also one Java does not parse as a server's (such as a
     * host with an underscore). An opaque URL with an {@code @} or a fragment shows only its scheme.
     */
    static String shown(URI url) {
        String authority = url.getRawAuthority();
        if (url.isOpaque()) {
            boolean plain = url.getRawFragment() == null && url.getRawSchemeSpecificPart().indexOf('@') < 0;
            return plain ? url.toString() : url.getScheme() + ":";
        }
        if (url.getRawQuery() == null && url.getRawFragment() == null
                && (authority == null || authority.indexOf('@') < 0)) {
            return url.toString();
        }
        StringBuilder shown = new StringBuilder();
        if (url.getScheme() != null) {
            shown.append(url.getScheme()).append(':');
        }
        if (authority != null) {
            shown.append("//").append(authority.substring(authority.lastIndexOf('@') + 1));
        }
        if (url.getRawPath() != null) {
            shown.append(url.getRawPath());
        }
        return shown.toString();
    }
}
