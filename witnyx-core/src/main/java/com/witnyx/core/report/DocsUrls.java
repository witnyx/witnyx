package com.witnyx.core.report;

/**
 * The documentation site and every docs link the CLI prints. This class and the {@code init} template are the only
 * places that name the host: the checks' {@code DOCS_URL}, the SARIF rules' {@code helpUri}, the text report and the
 * {@code WX-CONFIG} hint all take their links from here. The pages these links name are permanent.
 */
public final class DocsUrls {

    /** The documentation site, without a trailing slash. */
    public static final String BASE = "https://docs.witnyx.dev";
    /** The page that describes every field of {@code .witnyx.yml}. */
    public static final String CONFIG = BASE + "/config";

    private DocsUrls() {
    }

    /** The page that explains one kind of finding: the base, {@code /findings/} and the kind's ID. */
    public static String finding(FindingKind kind) {
        return BASE + "/findings/" + kind.id();
    }
}
