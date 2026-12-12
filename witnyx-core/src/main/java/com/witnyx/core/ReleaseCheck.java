package com.witnyx.core;

import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.checks.Check;
import com.witnyx.core.checks.CheckContext;
import com.witnyx.core.checks.DisclosureCheck;
import com.witnyx.core.checks.EolCheck;
import com.witnyx.core.checks.ExploitedCheck;
import com.witnyx.core.checks.QualityCheck;
import com.witnyx.core.checks.VulnerabilityCheck;
import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.disclosure.DisclosureSources;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.checks.quality.QualityAssessor;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.PublicUrlCheck;
import com.witnyx.core.feeds.SecurityTxtClient;
import com.witnyx.core.feeds.eol.EolCatalog;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.euvd.EuvdIndex;
import com.witnyx.core.feeds.kev.KevCatalog;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.feeds.osv.OsvVulnerability;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.FailOnPolicy;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.policy.NotAffectedPolicy;
import com.witnyx.core.policy.ProductOverride;
import com.witnyx.core.policy.SupportUntil;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.repo.ManifestIndex;
import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.DataSourceStatus;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.ProductInfo;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Result;
import com.witnyx.core.report.SbomInfo;
import com.witnyx.core.report.Summary;
import com.witnyx.core.report.SupportPeriod;
import com.witnyx.core.report.ToolInfo;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** The single entry point: an SBOM and options in, a report out. Holds no static state. */
public final class ReleaseCheck {

    private final OsvClient osv;
    private final KevClient kev;
    private final EuvdClient euvd;
    private final EolClient eol;
    private final SecurityTxtClient securityTxt;
    private final PublicUrlCheck publicUrls;
    private final Clock clock;
    private final EolCheck eolCheck = new EolCheck();
    private final List<Check> checks = List.of(new ExploitedCheck(), eolCheck, new VulnerabilityCheck(),
            new QualityCheck(), new DisclosureCheck());
    private final QualityAssessor qualityAssessor = new QualityAssessor();

    /**
     * Where SECURITY.md is looked for, in GitHub's order; "" is the repository root. Spec §7.4 lists the three as
     * alternatives, so a contact in any of them is enough.
     */
    private static final List<String> SECURITY_MD_FOLDERS = List.of(".github", "", "docs");
    private static final int MAX_REPOSITORY_FILE_BYTES = 64 * 1024;

    /** The step added to nextActions when the EU legal minimum fails. */
    static final String EU_MINIMUM_ACTION = "Regenerate the SBOM after the build so it names the product and lists "
            + "its direct dependencies (EU legal minimum)";

    public ReleaseCheck(OsvClient osv, KevClient kev, Clock clock) {
        this(osv, kev, null, null, clock);
    }

    public ReleaseCheck(OsvClient osv, KevClient kev, EuvdClient euvd, Clock clock) {
        this(osv, kev, euvd, null, clock);
    }

    public ReleaseCheck(OsvClient osv, KevClient kev, EuvdClient euvd, EolClient eol, Clock clock) {
        this(osv, kev, euvd, eol, null, clock);
    }

    /**
     * @param euvd        ENISA's exploited list; null leaves the ENISA tag out
     * @param eol         endoflife.date's products; null leaves the end-of-life check out
     * @param securityTxt fetches a security.txt URL; null means a given URL is reported as not fetched
     */
    public ReleaseCheck(OsvClient osv, KevClient kev, EuvdClient euvd, EolClient eol, SecurityTxtClient securityTxt,
                        Clock clock) {
        this(osv, kev, euvd, eol, securityTxt, PublicUrlCheck.system(), clock);
    }

    /**
     * @param publicUrls decides whether a security.txt URL from the config file may be fetched (Plan 4A ruling 8);
     *                   the other constructors use {@link PublicUrlCheck#system()}
     */
    public ReleaseCheck(OsvClient osv, KevClient kev, EuvdClient euvd, EolClient eol, SecurityTxtClient securityTxt,
                        PublicUrlCheck publicUrls, Clock clock) {
        this.osv = osv;
        this.kev = kev;
        this.euvd = euvd;
        this.eol = eol;
        this.securityTxt = securityTxt;
        this.publicUrls = Objects.requireNonNull(publicUrls, "publicUrls");
        this.clock = clock;
    }

    public Report run(Sbom sbom, CheckOptions options) {
        // Ruling 10: refuse a security.txt or SECURITY.md URL that may not be fetched before any network work. The
        // report names these URLs as given, so one with user info, a query or a fragment is refused too.
        URI securityTxtUrl = securityTxtUrl(options);
        if (securityTxtUrl != null) {
            SecurityTxtClient.requireAllowed(securityTxtUrl);
        }
        if (options.securityMdUrl() != null) {
            SecurityTxtClient.requireAllowedSecurityMd(options.securityMdUrl());
        }
        Instant now = clock.instant();
        Deadline deadline = Deadline.after(options.timeout(), clock);
        Coverage coverage = new Coverage(sbom);
        // Plan 4A ruling 9: the four sources load at once, on virtual threads, under the one deadline. Their lines
        // go into dataSources in this fixed order, whatever order they finish in.
        Sourced<Map<Purl, List<OsvVulnerability>>> osvAnswer;
        Sourced<KevCatalog> kevAnswer;
        Sourced<EuvdIndex> euvdAnswer;
        Sourced<EolCatalog> eolAnswer;
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Sourced<Map<Purl, List<OsvVulnerability>>>> osvTask =
                    pool.submit(() -> lookUpVulnerabilities(sbom, options, deadline));
            Future<Sourced<KevCatalog>> kevTask = pool.submit(() -> loadKev(options, now, deadline));
            Future<Sourced<EuvdIndex>> euvdTask = pool.submit(() -> loadEuvd(options, now, deadline));
            Future<Sourced<EolCatalog>> eolTask = pool.submit(() -> loadEol(options, now, deadline));
            osvAnswer = join(osvTask, pool);
            kevAnswer = join(kevTask, pool);
            euvdAnswer = join(euvdTask, pool);
            eolAnswer = join(eolTask, pool);
        }
        // Null when OSV gave no answer (offline, nothing to query, or failed): those counts are then left out.
        Map<Purl, List<OsvVulnerability>> vulnerabilities = coverage.take(osvAnswer);
        KevCatalog catalog = coverage.take(kevAnswer);
        EuvdIndex enisa = coverage.take(euvdAnswer);
        EolCatalog endOfLife = coverage.take(eolAnswer);

        QualityResult quality = qualityAssessor.assess(sbom);
        DisclosureSources disclosure = gatherDisclosure(options, coverage, deadline);
        CheckContext context = CheckContext.of(sbom.components(), now)
                .withVulnerabilities(vulnerabilities == null ? Map.of() : vulnerabilities)
                .withKev(catalog)
                .withEuvd(enisa)
                .withEol(endOfLife)
                .withQuality(quality)
                .withDisclosure(disclosure)
                .withSupportUntil(supportUntil(options.config()));
        List<Finding> findings = new ArrayList<>();
        for (Check check : checks) {
            findings.addAll(check.run(context));
        }
        findings = new ArrayList<>(NotAffectedPolicy.apply(findings, options.config().notAffected(),
                LocalDate.ofInstant(now, ZoneOffset.UTC)));
        findings.sort(ReportFindings.ORDER); // one order for every output (spec §12.2); before the five-item trim

        // quality is null when the Sbom has no facts: SbomLoader always fills them, a library caller may not.
        List<String> triggered = FailOnPolicy.evaluate(options.failOn(), findings,
                quality == null ? null : quality.verdict());
        int exitCode = !triggered.isEmpty() ? 1 : (!coverage.complete && options.strict() ? 2 : 0);
        Result result = new Result(Result.statusOf(!triggered.isEmpty(), coverage.complete), coverage.complete,
                options.failOn().stream().map(FailOnRule::id).toList(), triggered, exitCode);

        // Manifest files only for what the report keeps: exploited and end-of-life findings are never trimmed, so
        // the next actions below see the same exploited findings, with their files.
        List<Finding> reported = withManifestFiles(ReportFindings.forReport(findings), options.repoDir());
        List<Finding> activeExploited = ReportFindings.unresolved(reported, FindingKind.EXPLOITED);
        List<Finding> malicious = ReportFindings.unresolvedMalicious(reported); // never trimmed by forReport
        int pastEndOfLife = (int) findings.stream()
                .filter(f -> ReportFindings.isPastEndOfLife(f) && FailOnPolicy.isUnresolved(f))
                .count();
        // A count whose check did not run is left out, never shown as 0 (Plan 3A ruling 3).
        boolean osvAnswered = vulnerabilities != null;
        Summary summary = new Summary(
                osvAnswered && catalog != null ? activeExploited.size() : null,
                endOfLife != null ? pastEndOfLife : null,
                osvAnswered ? ReportFindings.vulnerabilityCounts(findings) : null,
                countWithStatus(findings, FindingStatus.NOT_AFFECTED),
                countWithStatus(findings, FindingStatus.PENDING_REVIEW));
        DisclosureResult disclosureResult = disclosure == null ? null : DisclosureCheck.result(disclosure, now);
        SupportPeriod supportPeriod = eolCheck.supportPeriod(context);
        NextActions actions = new NextActions();
        addFindingActions(actions, malicious, activeExploited, quality,
                failedQualityRule(options.failOn(), triggered), reported);
        addDisclosureActions(actions, disclosureResult, reported);
        addAssessmentActions(actions, findings, options.config());
        addSupportPeriodAction(actions, context.supportUntil(), now, options.config());
        return new Report(
                Report.SCHEMA,
                new ToolInfo("witnyx", WitnyxVersion.get()),
                DateTimeFormatter.ISO_INSTANT.format(now),
                options.caller(),
                product(sbom, options.config().product()),
                new SbomInfo(options.sbomPath(), sbom.format().id(), sbom.specVersion(), sbom.sha256(),
                        sbom.components().size(), coverage.notChecked, coverage.withoutPackageUrl),
                result,
                summary,
                quality,
                disclosureResult,
                reported,
                coverage.sources,
                actions.steps,
                activeExploited.isEmpty() ? null : RegulatoryNote.standard(),
                // The four fixed notes in every report for an agent, none otherwise (spec §12.3, ruling 6).
                options.caller().isAgent() ? AgentNotes.STANDARD : List.of(),
                supportPeriod,
                // As given, like the SBOM path: fix.files are relative to it (issue #8).
                options.repoDir() == null ? null : options.repoDir().toString(),
                actions.byFinding);
    }

    /**
     * The vulnerabilities OSV knows per package. No value when OSV gave no answer (offline, nothing to query, or the
     * lookup failed): then no component counts as checked, and the summary leaves out the counts OSV would give.
     */
    private Sourced<Map<Purl, List<OsvVulnerability>>> lookUpVulnerabilities(Sbom sbom, CheckOptions options,
                                                                             Deadline deadline) {
        Set<Purl> checkable = new LinkedHashSet<>();
        for (Component c : sbom.components()) {
            if (c.hasVersionedPurl()) {
                checkable.add(c.purl());
            }
        }
        if (options.offline()) {
            return Sourced.incomplete(DataSourceStatus.required("osv", "skipped", null, "offline mode"));
        }
        if (checkable.isEmpty()) {
            return Sourced.incomplete(DataSourceStatus.required("osv", "skipped", null,
                    "no component has a package URL with a version"));
        }
        try {
            Map<Purl, Set<String>> ids = osv.queryIds(checkable, deadline);
            Set<String> allIds = new LinkedHashSet<>();
            ids.values().forEach(allIds::addAll);
            Map<String, OsvVulnerability> details = osv.fetch(allIds, deadline);
            Map<Purl, List<OsvVulnerability>> vulnerabilities = new HashMap<>();
            // Each package's list follows OSV's querybatch order, never the order the records arrived in.
            ids.forEach((purl, set) -> vulnerabilities.put(purl,
                    set.stream().map(details::get).filter(Objects::nonNull).toList()));
            return Sourced.answered(vulnerabilities, DataSourceStatus.required("osv", "ok", null, null));
        } catch (FeedException e) {
            return Sourced.incomplete(DataSourceStatus.required("osv", "error", null, e.getMessage()));
        }
    }

    private static int countWithStatus(List<Finding> findings, FindingStatus status) {
        return ReportFindings.withStatus(findings, status).size();
    }

    private Sourced<KevCatalog> loadKev(CheckOptions options, Instant now, Deadline deadline) {
        try {
            KevCatalog catalog = kev.load(options.offline(), deadline);
            return Sourced.answered(catalog, cachedStatus("cisa-kev", true, catalog.fromCache(), catalog.fetchedAt(),
                    catalog.fallbackReason(), now));
        } catch (FeedException e) {
            return Sourced.incomplete(DataSourceStatus.required("cisa-kev", "error", null, e.getMessage()));
        }
    }

    private Sourced<EuvdIndex> loadEuvd(CheckOptions options, Instant now, Deadline deadline) {
        if (euvd == null) {
            return Sourced.notConfigured();
        }
        try {
            EuvdIndex index = euvd.load(options.offline(), deadline);
            return Sourced.answered(index, cachedStatus("enisa-euvd", false, index.fromCache(), index.fetchedAt(),
                    index.fallbackReason(), now));
        } catch (FeedException e) {
            return Sourced.failed(DataSourceStatus.optional("enisa-euvd", "error", null,
                    e.getMessage() + "; exploited findings are shown without the ENISA tag"));
        }
    }

    /**
     * endoflife.date is optional, unless {@code eol} is among the --fail-on rules (issue #7): that rule cannot be
     * evaluated without the data, so the source is then required, and the run is incomplete when it fails.
     */
    private Sourced<EolCatalog> loadEol(CheckOptions options, Instant now, Deadline deadline) {
        if (eol == null) {
            return Sourced.notConfigured();
        }
        boolean required = options.failOn().stream().anyMatch(rule -> rule.kind() == FailOnRule.Kind.EOL);
        try {
            EolCatalog catalog = eol.load(options.offline(), deadline);
            return Sourced.answered(catalog, cachedStatus("endoflife-date", required, catalog.fromCache(),
                    catalog.fetchedAt(), catalog.fallbackReason(), now));
        } catch (FeedException e) {
            DataSourceStatus status = new DataSourceStatus("endoflife-date", "error", null,
                    e.getMessage() + "; end-of-life check skipped", required);
            return required ? Sourced.incomplete(status) : Sourced.failed(status);
        }
    }

    /**
     * The loader's answer. The loaders catch every FeedException, so a failure here is a bug (a RuntimeException or
     * an Error): it stops the other loads and propagates as it is, to become WX-INTERNAL as before.
     */
    private static <T> T join(Future<T> task, ExecutorService pool) {
        try {
            return task.get();
        } catch (ExecutionException e) {
            pool.shutdownNow();
            if (e.getCause() instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (e.getCause() instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException(e.getCause());
        } catch (InterruptedException e) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while loading the data sources", e);
        }
    }

    /**
     * What one data source gave.
     *
     * @param value      the data; null when the source gave none
     * @param status     its line in dataSources; null when the source is not configured
     * @param incomplete whether its failure leaves the check incomplete (a required source)
     */
    private record Sourced<T>(T value, DataSourceStatus status, boolean incomplete) {

        static <T> Sourced<T> answered(T value, DataSourceStatus status) {
            return new Sourced<>(value, status, false);
        }

        /** A required source that gave nothing: no component counts as checked. */
        static <T> Sourced<T> incomplete(DataSourceStatus status) {
            return new Sourced<>(null, status, true);
        }

        /** An optional source that gave nothing: noted, and the check stays complete. */
        static <T> Sourced<T> failed(DataSourceStatus status) {
            return new Sourced<>(null, status, false);
        }

        static <T> Sourced<T> notConfigured() {
            return new Sourced<>(null, null, false);
        }
    }

    /** "ok" after a download; "cached" with its age otherwise, noting why when a download failed. */
    private static DataSourceStatus cachedStatus(String name, boolean required, boolean fromCache, Instant fetchedAt,
                                                 String fallbackReason, Instant now) {
        Long ageHours = fromCache ? Duration.between(fetchedAt, now).toHours() : null;
        String message = fallbackReason == null ? null : "download failed (" + fallbackReason + "); using the cached copy";
        return new DataSourceStatus(name, fromCache ? "cached" : "ok", ageHours, message, required);
    }

    /**
     * The report's next actions in order, and the findings each is about (issue #9): explain_finding gives a finding
     * the steps linked to it, and so never matches a step by the words in it.
     */
    private static final class NextActions {

        private final List<String> steps = new ArrayList<>();
        private final Map<Report.FindingKey, List<String>> byFinding = new LinkedHashMap<>();

        /** Adds {@code step} once, about each of {@code findings}; a step already there gains the findings. */
        void add(String step, Collection<Finding> findings) {
            if (!steps.contains(step)) {
                steps.add(step);
            }
            for (Finding finding : findings) {
                List<String> linked = byFinding.computeIfAbsent(Report.FindingKey.of(finding),
                        key -> new ArrayList<>());
                if (!linked.contains(step)) {
                    linked.add(step);
                }
            }
        }
    }

    /** The findings in {@code findings} with {@code id}. */
    private static List<Finding> withId(List<Finding> findings, String id) {
        return findings.stream().filter(f -> f.id().equals(id)).toList();
    }

    /**
     * @param failedQuality the quality rule that failed the build; null when none did. A failed EU legal minimum
     *                      already has its own step, so the completeness step is added only when that passed.
     * @param reported      the findings the report keeps, which the quality steps are about
     */
    private static void addFindingActions(NextActions actions, List<Finding> malicious, List<Finding> activeExploited,
                                          QualityResult quality, FailOnRule failedQuality, List<Finding> reported) {
        // Known malicious packages first: removing them comes before any upgrade (Plan N1).
        for (Finding f : malicious) {
            actions.add("Remove " + f.component().name()
                    + (f.component().version() == null ? "" : " " + f.component().version())
                    + ", a known malicious package (" + f.id() + "), and check the machines that installed it",
                    List.of(f));
        }
        for (Finding f : activeExploited) {
            actions.add(f.fix() != null && f.fix().to() != null
                    ? "Upgrade " + f.component().name() + " to " + f.fix().to() + inFiles(f.fix()) + " (" + f.id() + ")"
                    : "Find a fixed version of " + f.component().name() + " for " + f.id(), List.of(f));
        }
        if (quality != null && !quality.euMinimumPass()) {
            actions.add(EU_MINIMUM_ACTION, withId(reported, QualityCheck.EU_MINIMUM));
        } else if (quality != null && failedQuality != null) {
            String gaps = quality.biggestGaps().stream()
                    .map(id -> quality.field(id).map(FieldCoverage::label).orElse(id))
                    .collect(Collectors.joining(", "));
            // About every field the SBOM leaves short: each lowers the score that failed the build.
            actions.add("Raise SBOM completeness to at least " + failedQuality.minimum() + "%"
                    + (gaps.isEmpty() ? "" : ": " + gaps), reported.stream().filter(QualityCheck::isFieldFinding)
                    .toList());
        }
    }

    /** The quality rule among those that failed the build; null when none did. */
    private static FailOnRule failedQualityRule(Set<FailOnRule> rules, List<String> triggered) {
        return rules.stream()
                .filter(r -> r.kind() == FailOnRule.Kind.QUALITY && triggered.contains(r.id()))
                .findFirst()
                .orElse(null);
    }

    /** The security.txt URL to fetch: the option (flag) before the config's; null when neither is set. */
    private static URI securityTxtUrl(CheckOptions options) {
        return options.securityTxtUrl() != null ? options.securityTxtUrl() : options.config().securityTxtUrl();
    }

    /**
     * SECURITY.md (.github, repository root, docs; name in any case; else the SECURITY.md URL when given) and
     * security.txt (the URL when given, flag before config, else .well-known/security.txt). Null when no repository
     * was given (spec §7.4). The URLs were already checked at the top of {@link #run}. Only files inside the
     * repository are read: a link that leads outside it counts as no file.
     */
    private DisclosureSources gatherDisclosure(CheckOptions options, Coverage coverage, Deadline deadline) {
        Path repo = options.repoDir();
        if (repo == null) {
            return null;
        }
        Path realRepo = realPath(repo);
        // The first SECURITY.md with a contact wins; without one, the first readable file is reported; without a
        // readable one, the first that could not be read (a note, never a finding).
        String mdPath = null;
        String mdContent = null;
        String unreadablePath = null;
        for (String folder : SECURITY_MD_FOLDERS) {
            Optional<RepositoryFile> file = findIgnoringCase(realRepo, folder.isEmpty() ? repo : repo.resolve(folder),
                    "SECURITY.md");
            if (file.isEmpty()) {
                continue;
            }
            String name = file.get().name();
            String path = folder.isEmpty() ? name : folder + "/" + name;
            String content = readCapped(file.get().realPath());
            if (content == null) {
                if (unreadablePath == null) {
                    unreadablePath = path;
                }
                continue;
            }
            boolean contact = DisclosureCheck.hasContact(content);
            if (mdContent == null || contact) {
                mdPath = path;
                mdContent = content;
            }
            if (contact) {
                break;
            }
        }
        boolean mdUnreadable = mdContent == null && unreadablePath != null;
        if (mdUnreadable) {
            mdPath = unreadablePath;
        }
        // GitHub's rule: a SECURITY.md published elsewhere, such as the owner's default in its .github repository,
        // applies only when the repository has no SECURITY.md at all. Its own file wins, with or without a contact,
        // and even when it cannot be read.
        if (mdPath == null && options.securityMdUrl() != null) {
            mdPath = options.securityMdUrl().toString(); // only the address: run() refused anything more
            mdContent = fetchSecurityMd(options, coverage, deadline);
            mdUnreadable = mdContent == null; // not fetched: a note, never a finding
        }

        URI url = securityTxtUrl(options);
        if (url == null) {
            Path txt = insideRepository(realRepo, repo.resolve(".well-known").resolve("security.txt"));
            String content = txt != null && Files.isRegularFile(txt, LinkOption.NOFOLLOW_LINKS) ? readCapped(txt) : null;
            return DisclosureSources.of(mdPath, mdContent, mdUnreadable, ".well-known/security.txt", false, content,
                    false, false);
        }
        if (options.offline() || securityTxt == null) {
            // Spec §9 ties --offline to air-gapped use, so the URL is never fetched then; nor without a client.
            String reason = options.offline() ? "offline mode" : "fetching a security.txt URL is not configured";
            coverage.add(DataSourceStatus.optional("security-txt", "skipped", null, reason + "; security.txt not checked"));
            return DisclosureSources.of(mdPath, mdContent, mdUnreadable, url.toString(), true, null, false, true);
        }
        try {
            PublicUrlCheck.Verdict verdict = urlFromConfig(options) ? publicUrls.check(url, deadline)
                    : PublicUrlCheck.Verdict.PUBLIC;
            if (verdict != PublicUrlCheck.Verdict.PUBLIC) {
                coverage.add(DataSourceStatus.optional("security-txt", "skipped", null,
                        configUrlNotFetched(options.config(), verdict)));
                return DisclosureSources.of(mdPath, mdContent, mdUnreadable, url.toString(), true, null, false, true);
            }
            String body = securityTxt.fetch(url, deadline);
            coverage.add(DataSourceStatus.optional("security-txt", "ok", null, null));
            return DisclosureSources.of(mdPath, mdContent, mdUnreadable, url.toString(), true, body, false, false);
        } catch (FeedException e) {
            coverage.add(DataSourceStatus.optional("security-txt", "error", null,
                    e.getMessage() + "; security.txt not checked"));
            return DisclosureSources.of(mdPath, mdContent, mdUnreadable, url.toString(), true, null, true, false);
        }
    }

    /**
     * The text at the SECURITY.md URL; null when it is not fetched (--offline, or no client) or cannot be, with a
     * "security-md" line in dataSources that says why. The URL is the operator's, so it is fetched as given.
     */
    private String fetchSecurityMd(CheckOptions options, Coverage coverage, Deadline deadline) {
        if (options.offline() || securityTxt == null) {
            String reason = options.offline() ? "offline mode" : "fetching a SECURITY.md URL is not configured";
            coverage.add(DataSourceStatus.optional("security-md", "skipped", null, reason + "; SECURITY.md not checked"));
            return null;
        }
        try {
            String text = securityTxt.fetchSecurityMd(options.securityMdUrl(), deadline);
            coverage.add(DataSourceStatus.optional("security-md", "ok", null, null));
            return text;
        } catch (FeedException e) {
            coverage.add(DataSourceStatus.optional("security-md", "error", null,
                    e.getMessage() + "; SECURITY.md not checked"));
            return null;
        }
    }

    /** A file found in the repository: its name as listed, and the real path to read (no links left in it). */
    private record RepositoryFile(String name, Path realPath) {
    }

    /**
     * The first regular file in the folder whose name matches, ignoring case, and whose real path is inside the
     * repository. An unreadable folder, or one that leads outside the repository, has none.
     */
    private static Optional<RepositoryFile> findIgnoringCase(Path realRepo, Path folder, String name) {
        Path realFolder = insideRepository(realRepo, folder);
        if (realFolder == null || !Files.isDirectory(realFolder, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        List<Path> matches;
        try (Stream<Path> entries = Files.list(realFolder)) {
            matches = entries.filter(p -> p.getFileName().toString().equalsIgnoreCase(name))
                    .sorted(Comparator.comparing(p -> p.getFileName().toString()))
                    .toList();
        } catch (IOException | UncheckedIOException e) {
            return Optional.empty(); // Files.list reports a failure while iterating as UncheckedIOException
        }
        for (Path match : matches) {
            Path real = insideRepository(realRepo, match);
            if (real != null && Files.isRegularFile(real, LinkOption.NOFOLLOW_LINKS)) {
                return Optional.of(new RepositoryFile(match.getFileName().toString(), real));
            }
        }
        return Optional.empty();
    }

    /** The real path of a repository, or null when it cannot be resolved (then no repository file is read). */
    private static Path realPath(Path repo) {
        try {
            return repo.toRealPath();
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * The real path of a file or folder when it is inside the repository; null when it is missing, cannot be
     * resolved or a link leads outside the repository (a pull request can commit such a link). Links that stay
     * inside, such as .github/SECURITY.md pointing to ../SECURITY.md, are kept.
     */
    private static Path insideRepository(Path realRepo, Path path) {
        if (realRepo == null) {
            return null;
        }
        try {
            Path real = path.toRealPath();
            return real.startsWith(realRepo) ? real : null;
        } catch (IOException e) {
            return null;
        }
    }

    /** At most 64 KiB of a repository file as UTF-8; null when it cannot be read. The path is a real path. */
    private static String readCapped(Path file) {
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return new String(in.readNBytes(MAX_REPOSITORY_FILE_BYTES), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * One step per "not affected" assessment that expires within {@link NotAffectedPolicy#EXPIRY_WARNING_DAYS} days
     * (Plan N1): once it expires, the finding counts again and can fail the build. Names the config file the
     * assessment came from.
     */
    private static void addAssessmentActions(NextActions actions, List<Finding> findings, WitnyxConfig config) {
        String file = config.source() != null ? config.source() : ConfigLoader.DEFAULT_FILE;
        findings.stream()
                .filter(f -> f.details().get(NotAffectedPolicy.EXPIRING) != null && f.component() != null)
                .forEach(f -> actions.add("Review the not-affected assessment of " + f.id() + " for "
                        + f.component().name() + " in " + file + ": it expires on "
                        + f.details().get(NotAffectedPolicy.EXPIRING), List.of(f)));
    }

    /** The declared end of the product's support period, from --support-until or product.supportUntil (Plan X6). */
    private static SupportUntil supportUntil(WitnyxConfig config) {
        return config.product() == null ? null : config.product().supportUntil();
    }

    /**
     * One step when the declared support period has already ended (Plan X6). The date is the manufacturer's, never
     * refused: the comparison runs as declared, and the step asks a person to check it.
     */
    private static void addSupportPeriodAction(NextActions actions, SupportUntil until, Instant now,
                                               WitnyxConfig config) {
        if (until == null || !until.hasEnded(LocalDate.ofInstant(now, ZoneOffset.UTC))) {
            return;
        }
        String file = config.source() != null ? config.source() : ConfigLoader.DEFAULT_FILE;
        // About the product, not about a finding.
        actions.add("Check the end of the support period, " + until.text() + " (--support-until or "
                + "product.supportUntil in " + file + "): that date has passed", List.of());
    }

    /** The disclosure steps, each about the disclosure finding the report keeps for its file. */
    private static void addDisclosureActions(NextActions actions, DisclosureResult r, List<Finding> reported) {
        if (r == null) {
            return;
        }
        List<Finding> md = withId(reported, DisclosureCheck.SECURITY_MD);
        switch (r.securityMd()) {
            case "missing" -> actions.add("Add SECURITY.md with a security contact (email address or URL)"
                    + "; witnyx init creates a template", md);
            case "no-contact" -> actions.add("Add a security contact (email address or URL) to "
                    + r.securityMdPath(), md);
            default -> {
            }
        }
        List<Finding> txt = withId(reported, DisclosureCheck.SECURITY_TXT);
        switch (r.securityTxt()) {
            case "missing" -> actions.add("Publish .well-known/security.txt with Contact and Expires (RFC 9116)", txt);
            case "invalid" -> actions.add("Fix security.txt (" + r.securityTxtSource()
                    + ") so it has a Contact and exactly one Expires (RFC 9116)", txt);
            case "expired" -> actions.add("Set a new Expires date in security.txt (" + r.securityTxtSource() + ")",
                    txt);
            case "expiring" -> actions.add("Renew Expires in security.txt (" + r.securityTxtSource() + ") before "
                    + r.securityTxtExpires().substring(0, 10), txt);
            default -> {
            }
        }
    }

    /**
     * Whether the URL came from .witnyx.yml rather than the flag. The config file is repository content: a pull
     * request can change it, so its URL is fetched only when {@link PublicUrlCheck} allows it. The flag is the
     * operator's own input and is always fetched.
     */
    private static boolean urlFromConfig(CheckOptions options) {
        return options.securityTxtUrl() == null && options.config().securityTxtUrl() != null;
    }

    /** The note for a config URL that is not fetched. It names the config file the URL came from. */
    private static String configUrlNotFetched(WitnyxConfig config, PublicUrlCheck.Verdict verdict) {
        String file = config.source() != null ? config.source() : ConfigLoader.DEFAULT_FILE;
        if (verdict == PublicUrlCheck.Verdict.PROXIED) {
            return "security.txt URL from " + file + " would go through a proxy, which resolves the host itself, so "
                    + "its address cannot be checked; not fetched";
        }
        return "security.txt URL from " + file + " points to a private or local address; not fetched";
    }

    /** Data-source results for the report, and how many components could be checked. */
    private static final class Coverage {

        final List<DataSourceStatus> sources = new ArrayList<>();
        final int total;
        /** The components never looked up, named in the report (spec §6, matching rules). */
        final List<ComponentRef> withoutPackageUrl;
        int notChecked;
        boolean complete = true;

        Coverage(Sbom sbom) {
            total = sbom.components().size();
            withoutPackageUrl = sbom.components().stream()
                    .filter(c -> !c.hasVersionedPurl())
                    .map(ComponentRef::of)
                    .toList();
            notChecked = withoutPackageUrl.size();
        }

        void add(DataSourceStatus status) {
            sources.add(status);
        }

        /** Adds the source's line, if it has one, and its effect on completeness; returns its value. */
        <T> T take(Sourced<T> answer) {
            if (answer.status() != null) {
                add(answer.status());
            }
            if (answer.incomplete()) {
                nothingChecked();
            }
            return answer.value();
        }

        /** A required source failed, so no component counts as checked. */
        void nothingChecked() {
            complete = false;
            notChecked = total;
        }
    }

    /**
     * Every fix that changes a dependency, upgrade or investigate, gets the manifest files in the repository that
     * likely declare its component (spec §7.1, Plan 3A ruling 10, Plan 3B ruling 9). With no fixed version known,
     * the fix still points at the file to change. The repository is scanned once, and only when there is a
     * repository and such a fix.
     */
    private static List<Finding> withManifestFiles(List<Finding> findings, Path repoDir) {
        if (repoDir == null || findings.stream().noneMatch(ReleaseCheck::changesADependency)) {
            return findings;
        }
        ManifestIndex index = ManifestIndex.scan(repoDir);
        List<Finding> out = new ArrayList<>(findings.size());
        for (Finding f : findings) {
            List<String> files = changesADependency(f) && f.component() != null && f.component().purl() != null
                    ? Purl.tryParse(f.component().purl()).map(index::filesFor).orElse(List.of())
                    : List.of();
            out.add(files.isEmpty() ? f : new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(),
                    f.details(), new Fix(f.fix().action(), f.fix().to(), files), f.docsUrl()));
        }
        return out;
    }

    /** An upgrade, or an investigation of a component with no fixed version known yet (ruling 9). */
    private static boolean changesADependency(Finding f) {
        return Fix.UPGRADE.equals(f.fix().action()) || Fix.INVESTIGATE.equals(f.fix().action());
    }

    /** " in pom.xml, core/pom.xml", or "" when no manifest file is known. */
    private static String inFiles(Fix fix) {
        return fix.files().isEmpty() ? "" : " in " + String.join(", ", fix.files());
    }

    /** The SBOM's product name and version, each replaced by .witnyx.yml when it sets one (spec §8.3). */
    private static ProductInfo product(Sbom sbom, ProductOverride override) {
        String name = override != null && override.name() != null ? override.name() : sbom.productName();
        String version = override != null && override.version() != null ? override.version() : sbom.productVersion();
        return new ProductInfo(name, version);
    }
}
