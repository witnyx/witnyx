---
title: End of life
description: A component's release cycle is past its end of life, reaches it within 90 days, or reaches it before the product's declared support period ends. Where the dates come from, how a component is matched, what happens without data, and when the finding fails the build.
---

A component you ship belongs to a release cycle that has reached the end of its support, or will within 90 days or before your product's declared support period ends.
After that date, its maintainers publish no more security fixes for it.

## What Witnyx found

A component in your software bill of materials (SBOM) belongs to a release cycle that endoflife.date lists, and that cycle is:

- **past end of life:** its end-of-life date is today or earlier, in UTC. When endoflife.date publishes no date, its own end-of-life flag decides. The finding has the severity `high`, and the text report shows it as `[WARN]`, or as `[FAIL]` when the `eol` rule fails the build.
- **within 90 days of it:** its end-of-life date is in the next 90 days. The finding has the severity `info`, shows as `[INFO]` and never fails the build.

```console run exit="0" sbom="cyclonedx-eol.json" excerpt
$ witnyx check bom.json
Witnyx release security check — legacy-app 1.0.0

[PASS] No actively exploited vulnerabilities found

[WARN] 1 component past end of life
  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 (org.springframework:spring-core 6.0.23)
```

The text and Markdown reports give one line per product and cycle, however many of its components the SBOM lists.
The line names the product and cycle as endoflife.date does, the date and the upgrade, then up to three components in brackets, with `and N more` when there are more.
Its wording changes with the facts:

- `is past end of life (date not published)` when there is no date;
- `; paid extended support until` and a date, when endoflife.date lists paid support that has not ended;
- `-> no supported release listed` when no supported cycle is known;
- `reaches end of life on` and the date, for a cycle within 90 days.

The JSON and SARIF reports keep one finding per component, because each component is its own evidence.
Each finding's ID is `eol:` followed by endoflife.date's product ID, `@` and the cycle, and its details hold the dates and the source:

```console run exit="0" sbom="cyclonedx-eol.json" excerpt
$ witnyx check bom.json --agent
    "id" : "eol:spring-framework@6.0",
    "kind" : "eol",
    "severity" : "high",
    "details" : {
      "product" : "Spring Framework",
      "productId" : "spring-framework",
      "cycle" : "6.0",
      "eolFrom" : "2024-06-30",
      "oldestSupported" : "7.0",
      "source" : "https://endoflife.date/spring-framework"
    },
```

### Before the support period ends

When you declare when the product's support period ends, as `product.supportUntil` in `.witnyx.yml` (see [`product`](/config#product)) or with `--support-until`, the check also compares each component's end of life with it.
A month, such as `2031-12`, runs to its last day; a day, such as `2031-06-15`, is the last day itself.
The date is yours, as you state it to the people who use the product: Witnyx never sets it, suggests one or judges it, and agents leave it to a person.

A component whose release cycle ends on or before the last day of the period is reported:

- a cycle past its end of life, or within 90 days of it, keeps its finding and its severity, and the finding's details also carry `beforeSupportPeriodEnd`;
- a cycle that ends later than that, but before the support period ends, gets a finding of its own, with the severity `info` and the same marker. It shows as `[INFO]` and never fails the build.

```console run exit="0" sbom="cyclonedx-eol.json" excerpt
$ witnyx check bom.json --support-until 2031-12
[WARN] 1 component past end of life
  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 (org.springframework:spring-core 6.0.23)

[INFO] No other component reaches end of life before the support period ends (2031-12)
  Compared 1 of 1 component: 1 ends before the support period ends.
```

The third block lists, per product and cycle, the components that the blocks above do not list already, and says `more` in its heading when those blocks hold some too.
Only components whose release cycle endoflife.date lists with an end date, or as past its end, can be compared.
The `Compared` line counts them, and how many end before the support period does. The others could not be compared, and that does not show that they are supported.
When no end-of-life data is available, the block says `Not compared with the support period` instead.
A declared end that has already passed is still compared: the report says it has passed, and the next steps ask you to check it.

In the JSON report, the marker's value is the declared end as written, and the top-level `supportPeriod` gives it with the two counts, `compared` and `endBefore`:

```console run exit="0" sbom="cyclonedx-eol.json" excerpt
$ witnyx check bom.json --support-until 2031-12 --agent
  "supportPeriod" : {
    "until" : "2031-12",
    "compared" : 1,
    "endBefore" : 1
  },
      "eolFrom" : "2024-06-30",
      "beforeSupportPeriodEnd" : "2031-12",
      "oldestSupported" : "7.0",
```

The report gets `supportPeriod` only when a date is declared, and a report without it is the same as before.
The field is new in Witnyx 0.6.0; a reader that validates reports against an older copy of the report schema refuses it.

## Where the data comes from

The dates come from [endoflife.date](https://endoflife.date).
Witnyx downloads its data for every product in one request, so endoflife.date learns nothing about your components.
A downloaded copy is used for 24 hours, and when a download fails, a cached copy up to 7 days old is used and a note says so.
`witnyx cache update` downloads it ahead of time (see [`cache update`](/reference/commands/cache-update)), and `witnyx version` shows how old the cached copy is (see [`version`](/reference/commands/version)).

### Which product a component belongs to

Only components with a package URL that has a version are matched.
Witnyx looks up the package URL without its version, in lower case, in this order:

1. Witnyx's own exact entries, such as `pkg:maven/org.hibernate/hibernate-core` for Hibernate ORM;
2. the package URLs that endoflife.date lists for its products;
3. Witnyx's own prefix entries, the longest first, such as `pkg:maven/org.springframework/spring-*` for every Spring Framework artifact.

A few of Witnyx's entries name no product: they keep artifacts that are versioned on their own out of a broader prefix.

### Which release cycle

The cycle is the one whose number is the longest whole-segment prefix of the version: `6.0.23` is in cycle `6.0`, and `2.14.1` is in cycle `2` when endoflife.date lists `2` but not `2.14`.
A leading `v` is ignored, and cycles without a number, such as `lts`, are never matched.

A component with no product, or whose version matches no cycle, gets no finding.
The absence of a finding does not show that a component is supported.

### When end-of-life data is missing

endoflife.date is an optional source, unless `eol` is a `--fail-on` rule.
When neither a download nor a usable cached copy is available, the end-of-life check is skipped.
Without `eol` among the `--fail-on` rules, a note says so and the check stays complete.
On a machine whose cache is empty, an offline run shows it:

```console run exit="0" sbom="cyclonedx-eol.json" excerpt
$ witnyx check bom.json --offline
Note: endoflife-date: No cached end-of-life data available for offline use; end-of-life check skipped
```

The count is then left out, never shown as 0: the Markdown report's table says `not checked`, and the JSON summary has no `eol` key.
In the JSON report's `dataSources`, `endoflife-date` has the status `error` and the same message.
With `eol` among the `--fail-on` rules, endoflife.date is a required source instead, because the rule cannot be evaluated without its data.
The check is then incomplete, not a pass: the headline says `[INCOMPLETE]` and names `endoflife-date` and why, `required` is `true` in `dataSources`, and `--strict` exits with 2.

## How to fix it

Move the component to a supported release cycle.
The fix names the latest release of the oldest supported cycle newer than yours: `-> upgrade to 7.0.10`, with `oldestSupported` set to `7.0` in the JSON report.
When no newer cycle is supported, it names the oldest supported cycle; when none is supported, the line says `-> no supported release listed`, and the way out is to replace the component.
When the repository in `--repo-dir` has manifest files that likely declare the component, the line names them, as it does for [actively exploited](/findings/exploited#how-to-fix-it) vulnerabilities.

For a cycle within 90 days of its end, plan the upgrade before the date.
For one that ends before the product's support period does, plan it within the support period: the fix says `investigate`, because the cycle may still be supported today.
Paid extended support is shown while endoflife.date lists it as running, but the finding stays.
An end-of-life finding cannot be assessed as not affected: assessments apply to vulnerabilities only.

## When it fails the build

Not by default: a component past end of life is a `[WARN]`.
With the rule `eol` in `--fail-on` or in `failOn` (see [`failOn`](/config#failon)), any component past end of life fails the build with exit code 1:

```console run exit="1" sbom="cyclonedx-eol.json" excerpt
$ witnyx check bom.json --fail-on eol
[FAIL] Build failed: --fail-on eol

[FAIL] 1 component past end of life
  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 (org.springframework:spring-core 6.0.23)
```

A cycle within 90 days of its end never fails the build, nor does one that only ends before the support period: its finding is `info`.
Rules you set replace the default, so keep `exploited` in the list: `--fail-on exploited,eol`.

**See also:** [Choose when the build fails](/guides/fail-on), [Work offline](/guides/offline) and [Complete and incomplete checks](/concepts/how-it-works#complete-and-incomplete-checks).
