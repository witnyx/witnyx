package com.witnyx.core.feeds.kev;

/** One entry of CISA's Known Exploited Vulnerabilities catalogue. {@code dateAdded} is ISO yyyy-MM-dd. */
public record KevEntry(String cveId, String dateAdded, boolean knownRansomwareUse) {
}
