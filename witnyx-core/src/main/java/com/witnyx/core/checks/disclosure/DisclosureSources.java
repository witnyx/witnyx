package com.witnyx.core.checks.disclosure;

/**
 * What {@link com.witnyx.core.ReleaseCheck} gathered for the disclosure check (spec §7.4). Paths are relative
 * to --repo-dir with '/' separators.
 *
 * @param securityMdPath         the SECURITY.md reported: the first with a contact, else the first readable one,
 *                               else the first that could not be read; null when there is none
 * @param securityMdContent      its text; null when there is none or it could not be read
 * @param securityMdUnreadable   a SECURITY.md exists but could not be read, and no readable one was found; a note,
 *                               never a finding
 * @param securityTxtSource      the URL when one was given, else ".well-known/security.txt"
 * @param securityTxtFromUrl     the source is a URL (fetched or not), not a repository file
 * @param securityTxt            the file, parsed once by {@link #of}; null when there is no file
 * @param securityTxtUnreachable the URL could not be fetched; a note, never a finding
 * @param securityTxtSkipped     a URL was given but not fetched (--offline, no SecurityTxtClient, or a URL from
 *                               the config file that points to a private or local address); a note, never a finding
 */
public record DisclosureSources(String securityMdPath, String securityMdContent, boolean securityMdUnreadable,
                                String securityTxtSource, boolean securityTxtFromUrl, SecurityTxt securityTxt,
                                boolean securityTxtUnreachable, boolean securityTxtSkipped) {

    /** The sources with the security.txt text parsed once ({@link SecurityTxt#parseCapped}); null text is no file. */
    public static DisclosureSources of(String securityMdPath, String securityMdContent, boolean securityMdUnreadable,
                                       String securityTxtSource, boolean securityTxtFromUrl, String securityTxtText,
                                       boolean securityTxtUnreachable, boolean securityTxtSkipped) {
        return new DisclosureSources(securityMdPath, securityMdContent, securityMdUnreadable, securityTxtSource,
                securityTxtFromUrl, SecurityTxt.parseCapped(securityTxtText), securityTxtUnreachable,
                securityTxtSkipped);
    }
}
