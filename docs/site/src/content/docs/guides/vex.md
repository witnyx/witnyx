---
title: Export and import VEX
description: Publish your approved "not affected" assessments as an OpenVEX document, and turn a supplier's VEX statements into entries that a person approves.
---

A VEX document (Vulnerability Exploitability eXchange) says, in a form that tools can read, whether a product is affected by a vulnerability.
Witnyx works with the "not affected" assessments in `.witnyx.yml` that [Mark a finding "not affected"](/guides/not-affected) describes:

- [`witnyx vex export`](/reference/commands/vex-export) writes your approved assessments as an OpenVEX document, so that the people and tools that use your product can read them;
- [`witnyx vex import`](/reference/commands/vex-import) reads a supplier's OpenVEX or CycloneDX VEX document and turns its "not affected" statements about the components you ship into entries that a person approves.

Both commands only read and write files: they make no network request.

## Export your assessments

```sh
witnyx vex export --author "Example Corp PSIRT" --output vex.openvex.json
```

`--author` names who issues the document: the person or organisation that speaks for the product.
It is required, because Witnyx cannot know who that is.
The software bill of materials (SBOM) is the one `witnyx check` would find, or the file that `--sbom` names.
`.witnyx.yml` is read from `--repo-dir`, or from the file that `--config` names.

An entry is exported when a check would mark its finding "not affected":

- it is approved: `approvedBy` is filled in, and `approvedOn` is today or earlier;
- it has not expired;
- its component is in the SBOM.

Every other entry is left out, and the output says why.
Pending entries are never exported, not even as "under investigation": nothing is published that no person approved.

Each exported entry becomes one statement of OpenVEX v0.2.0:

| Statement field | Value |
|---|---|
| `vulnerability.name` | The entry's `id`. |
| `products` | The product: `--product`, or else the package URL that the SBOM gives the product itself. The SBOM components that the entry matches are its `subcomponents`, each with its version. |
| `status` | `not_affected`. |
| `justification` | The entry's `justification`. |
| `impact_statement` | The entry's `note`, when it has one. |
| `timestamp` | `approvedOn`, at midnight UTC. |

The statement names your product, with the component inside it, because the assessment is about how your product uses the component.
It does not say that the component is safe wherever it is used.

**What is published.**
The note becomes the impact statement, so write notes that you are willing to show to the people who use your product.
`approvedBy` and `assessedBy` are never exported, because they hold people's names and email addresses.

The document's `@id` is a `urn:uuid:` ID made from the author, the product and the statements, so the same approvals give the same ID.
Its `timestamp` is the time of the export, and `tooling` names the Witnyx version.

The output lists each statement, and each entry that was left out with the reason:

```text
exported CVE-2021-44228 for pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1: vulnerable_code_not_in_execute_path
left out CVE-2024-0001 for pkg:npm/%40angular/core: pending human review: approvedBy is empty
wrote vex.openvex.json: 1 statement about pkg:maven/com.example/my-app@2.4.1
next: Publish vex.openvex.json with the release
next: Have a person review the pending entries in .witnyx.yml; approved entries are exported the next time
```

An OpenVEX document needs at least one statement.
When no approved entry applies, `export` writes no file, says so, and still exits with code 0, so a release without assessments does not fail.

## Publish it with a release

Publish the file next to the SBOM of the same release, for example as a release asset.
[GitHub Actions](/ci/github-actions#publish-a-vex-document-with-a-release) shows a workflow that attaches it to each GitHub release, only when there is a file.
The Action `witnyx/check` does it with `attach-to-release: true` and `vex-author`, and attaches the document as `witnyx-report.openvex.json`, next to the SBOM and the reports: see [Attach the evidence to each release](/ci/github-actions#attach-the-evidence-to-each-release).

## Import a supplier's statements

When a supplier publishes a VEX document for a component you ship, import its "not affected" statements.
Without `--write`, `import` only shows what it would add:

```sh
witnyx vex import acme.openvex.json
```

Read the list, then add the entries to `.witnyx.yml`:

```sh
witnyx vex import acme.openvex.json --write
```

```text
added CVE-2021-44228 for pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1: vulnerable_code_not_in_execute_path, assessed by Acme PSIRT (OpenVEX), expires 2027-12-04
skipped CVE-2024-0001 for pkg:npm/%40angular/core@17.0.0: its status is affected; only not_affected statements are imported
wrote .witnyx.yml: 1 pending entry added
next: Have a person check each new entry in .witnyx.yml against how the product uses the component, then fill in approvedBy and approvedOn to approve it
```

Every new entry is pending human review:

- `assessedBy` names the supplier and the format, such as `Acme PSIRT (OpenVEX)`;
- `note` says where the statement came from (the file, the document's ID, the statement's date and the product it was part of) and keeps the supplier's reason, at most 500 characters in all;
- `approvedBy` and `approvedOn` stay empty;
- `expires` is `--expires`, or 12 months from today.

```yaml title=".witnyx.yml"
version: 1
notAffected:
  - id: CVE-2021-44228
    component: pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
    justification: vulnerable_code_not_in_execute_path
    note: "From acme.openvex.json (https://acme.example/vex/2026-001), statement of 2026-11-01, as part of pkg:maven/com.acme/widget@3.0.0: Widget never passes user input to a logger."
    assessedBy: Acme PSIRT (OpenVEX)
    approvedBy:
    approvedOn:
    expires: 2027-12-04
```

**Import never approves.**
Until a person approves an entry, its finding still counts for the failure rules, and the report lists it under "Pending human review".
A supplier speaks about its own product: a statement that the vulnerable code is not in the execute path of the supplier's product may not hold for the way your product uses the component.
So a person reads each statement, checks that it fits your product, and then fills in `approvedBy` and `approvedOn`, as [Pending entries](/guides/not-affected#pending-entries) describes.
There is no option that approves an entry.

`--write` changes `.witnyx.yml` in `--repo-dir` as text, so its comments stay.
It writes only a regular file at the top of the repository, never through a symbolic link, and replaces it in one step.
When it cannot change the file safely, for example when the file has `notAffected: []`, it writes nothing, and the error holds the entries as YAML for a person to paste.

### What is imported

- Only `not_affected` statements. OpenVEX's `affected`, `fixed` and `under_investigation`, and every CycloneDX state other than `not_affected`, `false_positive` included, are skipped.
- Of the statements about the same vulnerability and component, the latest one decides: by its timestamp, then by its place in the document. A statement about every version of a package counts as a statement about each version you ship. When the latest one says anything other than `not_affected`, nothing is imported for that pair.
- Only statements with a justification. A statement that gives only a reason in words is skipped: an entry needs one of the five justifications, and `import` never chooses one.
- Only components in the SBOM, matched as a check matches them. Each entry names the version the SBOM gives the component, so a supplier's statement about every version of its library adds only the versions you ship. An entry without a version would also cover a later version that may be affected.
- Never an entry that `.witnyx.yml` already covers: one for the same ID and the same component, or the same package without a version. The first entry that matches a finding decides, so a second one would change nothing.

The output lists every statement that was skipped, with the reason.

### Which component an entry names

An entry names one component by the package URL that the SBOM gives it, with its version.

- **OpenVEX.** A statement whose product has `subcomponents` gives one entry for each subcomponent, and the note names the product it was part of. Without subcomponents, the entry names the product. A product or subcomponent named only by a CPE or by hashes is skipped.
- **CycloneDX.** The `ref` of each `affects` item must give a package URL: the `bom-ref` of a component in the same document that has one, a package URL itself, or a BOM-Link whose last part is a package URL. Anything else is skipped, and so is an `affects` item with `versions`, because version ranges are not evaluated.

### CycloneDX justifications

CycloneDX has nine justifications and OpenVEX five.
No official mapping exists between them, so Witnyx uses its own, and the note keeps the CycloneDX label for the person who approves the entry:

| CycloneDX | OpenVEX, in the entry |
|---|---|
| `code_not_present` | `vulnerable_code_not_present` |
| `code_not_reachable` | `vulnerable_code_not_in_execute_path` |
| `requires_dependency` | `component_not_present` |
| `requires_configuration`, `requires_environment` | `vulnerable_code_cannot_be_controlled_by_adversary` |
| `protected_by_compiler`, `protected_at_runtime`, `protected_at_perimeter`, `protected_by_mitigating_control` | `inline_mitigations_already_exist` |

`import` reads OpenVEX in JSON and CycloneDX BOMs in JSON with a `vulnerabilities` list.
It does not read CycloneDX XML or CSAF.

## For AI agents

In agent mode, both commands print one JSON document, described by the [VEX summary schema](/reference/schemas/vex).
An agent runs `witnyx vex import` without `--write` first, shows the user the entries it would add, and passes `--write` only when the user agrees.
It never fills in `approvedBy` or `approvedOn`.
