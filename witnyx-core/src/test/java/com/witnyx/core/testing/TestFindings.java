package com.witnyx.core.testing;

import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;

import java.util.Map;

/** Findings and report texts for tests that need only a kind, a severity and a status. */
public final class TestFindings {

    private TestFindings() {
    }

    /** A finding on pkg:npm/a@1 with no details, an "investigate" fix and its kind's docs URL. */
    public static Finding finding(String id, FindingKind kind, Severity severity, FindingStatus status) {
        return new Finding(id, kind, severity, status, new ComponentRef("pkg:npm/a@1", "a", "1"), Map.of(),
                Fix.investigate(), docsUrl(kind));
    }

    /** The same, with the ID "X-1", for tests where the ID does not matter. */
    public static Finding finding(FindingKind kind, Severity severity, FindingStatus status) {
        return finding("X-1", kind, severity, status);
    }

    /** The docs page the checks give a kind of finding: https://docs.witnyx.dev/findings/ and the kind. */
    public static String docsUrl(FindingKind kind) {
        return "https://docs.witnyx.dev/findings/" + kind.id();
    }

    /**
     * The data-source note ReleaseCheck writes when a security.txt URL from {@code configFile} is not fetched. It
     * repeats ReleaseCheck's sentence on purpose: a test's expected text is never taken from the code under test.
     * Every test that uses it compares it with a real report, so the two copies cannot drift apart unnoticed.
     */
    public static String configUrlNotFetched(String configFile) {
        return "security.txt URL from " + configFile + " points to a private or local address; not fetched";
    }
}
