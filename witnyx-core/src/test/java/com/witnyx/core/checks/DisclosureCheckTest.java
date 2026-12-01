package com.witnyx.core.checks;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.disclosure.DisclosureSources;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DisclosureCheckTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");
    private static final String REPO_TXT = ".well-known/security.txt";
    private static final String URL = "https://example.com/.well-known/security.txt";
    private static final String MD = "# Security\n\nReport problems to security@example.com.\n";

    private static String securityTxt(String expires) {
        return "Contact: mailto:security@example.com\nExpires: " + expires + "\n";
    }

    /** A URL source when {@code txtSource} is a URL; the production code is told, the test helper decides. */
    private static DisclosureSources sources(String md, String txtSource, String txt, boolean unreachable) {
        boolean fromUrl = txtSource != null && txtSource.startsWith("https://");
        return DisclosureSources.of(md == null ? null : "SECURITY.md", md, false, txtSource, fromUrl, txt, unreachable,
                false);
    }

    private static List<Finding> run(DisclosureSources sources) {
        return new DisclosureCheck().run(CheckContext.of(List.of(), NOW).withDisclosure(sources));
    }

    @Test
    void passesWithAContactAndAValidSecurityTxt() {
        DisclosureSources sources = sources(MD, REPO_TXT, securityTxt("2027-05-20T00:00:00Z"), false);

        assertThat(DisclosureCheck.result(sources, NOW))
                .isEqualTo(new DisclosureResult("found", "SECURITY.md", "valid", REPO_TXT, "2027-05-20T00:00:00Z"));
        assertThat(run(sources)).isEmpty();
    }

    @Test
    void securityMdNeedsAnEmailAddressOrAWebAddress() {
        assertThat(DisclosureCheck.result(sources("Ask on our forum.", REPO_TXT, null, false), NOW).securityMd())
                .isEqualTo("no-contact");
        assertThat(DisclosureCheck.result(sources("See HTTPS://example.com/security", REPO_TXT, null, false), NOW)
                .securityMd()).isEqualTo("found");
        assertThat(DisclosureCheck.result(sources("Mail security@example.com", REPO_TXT, null, false), NOW)
                .securityMd()).isEqualTo("found");
        // A pinned package is not an email address (Contacts.containsEmail, Task 8).
        assertThat(DisclosureCheck.result(sources("We pin lodash@4.17.21.", REPO_TXT, null, false), NOW)
                .securityMd()).isEqualTo("no-contact");
        assertThat(DisclosureCheck.hasContact("Mail security@example.com")).isTrue();
        assertThat(DisclosureCheck.hasContact("We pin lodash@4.17.21.")).isFalse();
    }

    @Test
    void theSecurityMdTemplateItselfStillReportsAMissingContact() {
        // An agent that copies the finding's template verbatim must not silence the check.
        DisclosureSources sources = sources(DisclosureCheck.SECURITY_MD_TEMPLATE, REPO_TXT, null, false);

        assertThat(DisclosureCheck.hasContact(DisclosureCheck.SECURITY_MD_TEMPLATE)).isFalse();
        assertThat(DisclosureCheck.result(sources, NOW).securityMd()).isEqualTo("no-contact");
    }

    @Test
    void findsAContactWrittenRightAfterAName() {
        assertThat(DisclosureCheck.hasContact("Report problems to Jane<jane@example.com>.")).isTrue();
    }

    @Test
    void reportsMissingFilesWithTemplates() {
        List<Finding> findings = run(sources(null, REPO_TXT, null, false));

        assertThat(findings).extracting(Finding::id).containsExactly("disclosure:security-md", "disclosure:security-txt");
        Finding md = findings.get(0);
        assertThat(md.kind()).isEqualTo(FindingKind.DISCLOSURE);
        assertThat(md.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(md.status()).isEqualTo(FindingStatus.ACTIVE);
        assertThat(md.component()).isNull();
        assertThat(md.fix()).isEqualTo(new Fix("add-file", null, List.of("SECURITY.md")));
        assertThat(md.docsUrl()).isEqualTo(DisclosureCheck.DOCS_URL);
        assertThat(md.details()).containsEntry("status", "missing");
        assertThat((String) md.details().get("template")).startsWith("# Security policy\n");
        Finding txt = findings.get(1);
        assertThat(txt.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(txt.fix()).isEqualTo(new Fix("add-file", null, List.of(REPO_TXT)));
        assertThat(txt.details())
                .containsEntry("status", "missing")
                .containsEntry("source", REPO_TXT)
                .containsEntry("template", "Contact: mailto:security@example.com\n"
                        + "Expires: 2027-11-14T00:00:00Z\nPreferred-Languages: en\n");
    }

    @Test
    void securityMdWithoutAContactNamesTheFile() {
        Finding md = run(DisclosureSources.of(".github/SECURITY.md", "Ask on our forum.", false, REPO_TXT, false,
                securityTxt("2027-05-20T00:00:00Z"), false, false)).getFirst();

        assertThat(md.details()).containsEntry("status", "no-contact").containsEntry("path", ".github/SECURITY.md");
        // Ruling 10: a SECURITY.md without a contact gets the template too.
        assertThat(md.details()).containsEntry("template", DisclosureCheck.SECURITY_MD_TEMPLATE);
        assertThat(md.fix()).isEqualTo(new Fix("edit-file", null, List.of(".github/SECURITY.md")));
    }

    @Test
    void reportsAnInvalidFileWithItsProblems() {
        DisclosureSources sources = sources(MD, REPO_TXT, "Contact: mailto:a@example.com\n", false);

        assertThat(DisclosureCheck.result(sources, NOW).securityTxt()).isEqualTo("invalid");
        assertThat(run(sources)).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
            assertThat(f.details()).containsEntry("status", "invalid").containsEntry("problems", List.of("no Expires field"));
            assertThat(f.fix()).isEqualTo(new Fix("edit-file", null, List.of(REPO_TXT)));
        });
    }

    @Test
    void anExpiredFileIsMedium() {
        DisclosureSources sources = sources(MD, REPO_TXT, securityTxt("2026-11-01T00:00:00Z"), false);

        assertThat(DisclosureCheck.result(sources, NOW).securityTxt()).isEqualTo("expired");
        assertThat(run(sources)).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
            assertThat(f.details()).containsEntry("status", "expired").containsEntry("expires", "2026-11-01T00:00:00Z")
                    .containsKey("template");
        });
    }

    @Test
    void expiringWithin30DaysIsInfo() {
        DisclosureSources soon = sources(MD, REPO_TXT, securityTxt("2026-12-01T00:00:00Z"), false);
        DisclosureSources inThirtyDays = sources(MD, REPO_TXT, securityTxt("2026-12-14T09:12:03Z"), false);

        assertThat(DisclosureCheck.result(soon, NOW).securityTxt()).isEqualTo("expiring");
        assertThat(run(soon)).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.INFO);
            assertThat(f.details()).containsEntry("status", "expiring").containsEntry("expires", "2026-12-01T00:00:00Z");
        });
        assertThat(DisclosureCheck.result(inThirtyDays, NOW).securityTxt()).isEqualTo("valid");
    }

    @Test
    void anUnreachableUrlIsNotAFinding() {
        DisclosureSources sources = sources(MD, URL, null, true);

        assertThat(DisclosureCheck.result(sources, NOW))
                .isEqualTo(new DisclosureResult("found", "SECURITY.md", "unreachable", URL, null));
        assertThat(run(sources)).isEmpty();
    }

    @Test
    void aUrlThatWasNotFetchedIsNotCheckedAndNotAFinding() {
        DisclosureSources sources = DisclosureSources.of("SECURITY.md", MD, false, URL, true, null, false, true);

        assertThat(DisclosureCheck.result(sources, NOW))
                .isEqualTo(new DisclosureResult("found", "SECURITY.md", "not-checked", URL, null));
        assertThat(run(sources)).isEmpty();
    }

    @Test
    void anUnreadableSecurityMdIsANoteNotAFinding() {
        DisclosureSources sources = DisclosureSources.of("docs/SECURITY.md", null, true, REPO_TXT, false,
                securityTxt("2027-05-20T00:00:00Z"), false, false);

        assertThat(DisclosureCheck.result(sources, NOW))
                .isEqualTo(new DisclosureResult("unreadable", "docs/SECURITY.md", "valid", REPO_TXT,
                        "2027-05-20T00:00:00Z"));
        assertThat(run(sources)).isEmpty();
    }

    @Test
    void theFlagNotTheSourceTextSaysWhetherThereIsAFileToEdit() {
        // A repository file never names a URL and a URL never names a file, but the check must not guess from text.
        Finding fromUrl = run(DisclosureSources.of("SECURITY.md", MD, false, REPO_TXT, true,
                "Contact: mailto:a@example.com\n", false, false)).getFirst();
        Finding fromFile = run(DisclosureSources.of("SECURITY.md", MD, false, "https://example.com/x", false,
                "Contact: mailto:a@example.com\n", false, false)).getFirst();

        assertThat(fromUrl.fix()).isEqualTo(new Fix("edit-file", null, List.of()));
        assertThat(fromFile.fix()).isEqualTo(new Fix("edit-file", null, List.of("https://example.com/x")));
    }

    @Test
    void parsesSecurityTxtOnceWhenTheSourcesAreBuilt() {
        DisclosureSources sources = sources(MD, REPO_TXT, "Contact: mailto:a@example.com\n", false);

        assertThat(sources.securityTxt().problems()).containsExactly("no Expires field");
        assertThat(DisclosureSources.of(null, null, false, REPO_TXT, false, null, false, false).securityTxt()).isNull();
    }

    @Test
    void aFetchedFileNamesNoFileToEdit() {
        assertThat(run(sources(MD, URL, "Contact: mailto:a@example.com\n", false))).singleElement()
                .satisfies(f -> assertThat(f.fix()).isEqualTo(new Fix("edit-file", null, List.of())));
    }

    @Test
    void aFileLargerThan32KiBIsInvalid() {
        String big = securityTxt("2027-05-20T00:00:00Z") + "#".repeat(32 * 1024);

        assertThat(run(sources(MD, REPO_TXT, big, false))).singleElement()
                .satisfies(f -> assertThat(f.details()).containsEntry("problems", List.of("larger than 32 KiB")));
    }

    @Test
    void doesNothingWithoutSources() {
        assertThat(new DisclosureCheck().run(CheckContext.of(List.of(), NOW))).isEmpty();
    }
}
