---
title: Compare two releases
description: Keep the SBOM and the check report of each release, and compare a new release with the last one using witnyx diff.
---

`witnyx diff` shows what changed between two releases: the components added, removed and updated, the licences that changed, the findings that are new or gone, and the change in SBOM quality.
It compares files, so it needs the software bill of materials (SBOM) and the check report of the old release.

On this page you keep those two files with each release, then compare a new build with the last release.

## Keep the files of each release

Write the JSON report next to the SBOM when you check a release, and attach both to the release.
With the GitHub CLI, in the job that publishes the release:

```sh
witnyx check bom.json --output json=witnyx-report.json
gh release upload "$TAG" bom.json witnyx-report.json
```

`TAG` is the release's tag, such as `v2.4.0`.
In a GitHub Actions job, `gh` needs `GH_TOKEN: ${{ github.token }}` in its environment and the `contents: write` permission.
The Action `witnyx/check` attaches both with one input, `attach-to-release: true`: see [Attach the evidence to each release](/ci/github-actions#attach-the-evidence-to-each-release).
Any other place that keeps each release's files works as well, such as a package registry or a storage bucket.

Keep the files as `check` wrote them.
`diff` reads only a report that `witnyx check` wrote with `--output json=PATH`, of report version 1; it refuses the text, Markdown, HTML and SARIF reports.

## Compare a build with the last release

Download the two files of the last release into a folder of their own, then compare:

```sh
gh release download --pattern bom.json --pattern witnyx-report.json --dir last-release
witnyx check bom.json --output json=witnyx-report.json
witnyx diff --old last-release/bom.json --old last-release/witnyx-report.json --new bom.json --new witnyx-report.json
```

Without a tag, `gh release download` takes the latest release.
`diff` tells an SBOM from a report by its content, so the order of the files on each side does not matter.
With only the SBOMs, `witnyx diff last-release/bom.json bom.json` compares the components and the quality; with only the reports, the findings and the quality.

For a pull-request comment or a job summary, add `--output markdown=witnyx-diff.md`.
The Markdown lists at most 50 rows in each table, so that a comment stays within GitHub's limit.
[witnyx diff](/reference/commands/diff) shows the whole output.

In GitHub Actions, the Action `witnyx/check` does this with one input, and posts the diff on each pull request: see [Compare with the last release](/ci/github-actions#compare-with-the-last-release).

## Read the diff

**"New" means new since the old report.**
A report holds the findings that the public data showed on the day it was written.
A vulnerability published after the old release shows as new even when the component did not change, so a new finding is not always caused by the change.
To see what a release's components have today, run `witnyx check` on its SBOM again.

**Ordinary vulnerabilities are counted, not listed.**
A report lists at most five vulnerabilities that are neither actively exploited nor known malicious packages, so `diff` compares them by their count per severity.
Listing them would show findings as new or gone when they only moved in or out of a report's five.
Actively exploited vulnerabilities, known malicious packages, end of life, SBOM quality and disclosure findings are listed in full.

**Quality is scored again when both SBOMs are there.**
This version of Witnyx scores both SBOMs, so the two scores use the same rules.
With reports only, each report's own score is shown, and the two may come from different versions of Witnyx.

**Notes say what was not compared.**
When only one side has an SBOM, the components are not compared; when only one has a report, the findings are not.
When a report's check was incomplete, a note says that some of its findings may be missing.

## What a diff does not tell you

`diff` shows what changed between two files.
It does not say whether a release is a substantial modification under the [EU Cyber Resilience Act](/concepts/eu-cyber-resilience-act), or whether the product meets the law: those are legal calls, which the diff can inform but not make.
It never fails a build either: it exits with 0 whatever changed.
To fail a build on a finding, use `witnyx check` and its [`--fail-on` rules](/guides/fail-on).

**See also:** [witnyx diff](/reference/commands/diff), [Diff document schema](/reference/schemas/diff) and [Report formats](/reference/report-formats).
