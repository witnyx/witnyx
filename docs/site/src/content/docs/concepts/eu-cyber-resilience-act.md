---
title: EU Cyber Resilience Act basics
description: What the EU Cyber Resilience Act asks of the makers of software and connected products, which parts Witnyx helps with, which it does not, and the key dates, each with its source.
---

The EU Cyber Resilience Act, [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), sets cybersecurity rules for products with digital elements made available on the EU market. This page sums up what the Act asks of a manufacturer, in terms you can act on in a release process, and where Witnyx fits. Each article named here links to the Act's text on EUR-Lex.

:::note[Not legal advice]
This page is a summary for developers. It is not legal advice. The Act's text decides what applies to your product, and whether your product is in scope is a question for you and your legal counsel.
:::

## Who it applies to

The Act covers products with digital elements: software or hardware products and their remote data processing solutions, including components placed on the market on their own ([Article 3(1)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). A manufacturer is anyone who develops such a product, or has it developed, and markets it under its own name or trademark, whether for payment, monetisation or free of charge ([Article 3(13)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).

Whether your product is in scope ([Article 2](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)), and which class it falls in ([Articles 7 and 8](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)), depends on what it is and how it reaches its users. The European Commission published [guidance on applying the Act](https://digital-strategy.ec.europa.eu/en/library/commission-publishes-new-guidance-support-timely-cyber-resilience-act-implementation) on 27 July 2026.

## What it asks of manufacturers

### Handle vulnerabilities for the whole support period

Annex I, Part II lists the vulnerability handling requirements ([Annex I](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). For each product you place on the market, they come down to these steps:

- Know what you ship: identify and document the product's components and their vulnerabilities, including in a software bill of materials (SBOM).
- Fix vulnerabilities without delay, with security updates, kept apart from feature updates where that is technically feasible.
- Test and review the product's security regularly.
- Once a fix is out, publish what it fixed: a description of the vulnerability, the affected product, its impact and severity, and how to remediate it.
- Have a policy on coordinated vulnerability disclosure, and a contact address where anyone can report a vulnerability.
- Distribute updates securely, without delay and free of charge, with advisory messages.

On the basis of your assessment of its cybersecurity risks, a product is made available without known exploitable vulnerabilities ([Annex I, Part I, point 2(a)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). When you build on third-party components, open source included, you exercise due diligence, and you report a vulnerability you find in a component to whoever maintains it ([Article 13(5) and (6)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).

The support period is at least five years, or as long as the product is expected to be in use when that is shorter ([Article 13(8)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). Its end date, at least the month and the year, is stated at the time of purchase ([Article 13(19)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). Each security update stays available for at least 10 years after it is issued, or for the rest of the support period if that is longer ([Article 13(9)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).

When you declare the end date in `.witnyx.yml` as [`product.supportUntil`](/config#productsupportuntil), the [End of life](/findings/eol#before-the-support-period-ends) check also lists the components whose own end of life comes before it.

### Keep an SBOM

The SBOM covers at least the product's top-level dependencies, in a commonly used, machine-readable format ([Annex I, Part II, point 1](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). It is part of the technical documentation, and a market surveillance authority can ask for it ([Annex VII, points 2(b) and 8](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). The Act leaves it to you whether to make it available to users; if you do, the information for users says where to find it ([Annex II, point 9](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). Annex II lists nine points for that information, and the free [information for users](https://witnyx.dev/user-information) page on witnyx.dev writes them out as text for your product's documentation, in your browser.

### Report actively exploited vulnerabilities

An actively exploited vulnerability is one with reliable evidence that a malicious actor has exploited it in a system without the owner's permission ([Article 3(42)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). It is not the same as a critical one: a flaw with a modest severity score can be exploited, and a critical one may never be.

When you become aware of one in your product, you notify it through the single reporting platform, to the CSIRT (computer security incident response team) designated as coordinator and to ENISA, the EU Agency for Cybersecurity ([Article 14(1)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)), in three steps:

| Step | Deadline | Source |
|---|---|---|
| Early warning | Within 24 hours of becoming aware | [Article 14(2)(a)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) |
| Vulnerability notification | Within 72 hours of becoming aware | [Article 14(2)(b)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) |
| Final report | No later than 14 days after a corrective or mitigating measure is available | [Article 14(2)(c)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) |

A severe incident that affects the security of the product follows the same 24-hour and 72-hour steps, with a final report within one month of the incident notification ([Article 14(3) and (4)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). You also inform the affected users, with the measures they can take to reduce the impact ([Article 14(8)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).

The deadlines count from the moment you become aware, so a record of when you found the vulnerability, and of what you decided about it, is worth keeping. The European Commission's [page on reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) and ENISA's [page on the Single Reporting Platform](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp) explain how to file a notification.

## What Witnyx helps with

Witnyx checks, records and prepares, one release at a time:

- **Evidence for each release.** Each `witnyx check` records when it ran (`checkedAt`), the SHA-256 of the SBOM it read, every finding, and the state of each data source. Write the [JSON report](/reference/report-formats#json) with `--output json=witnyx-report.json` and keep it with the release.
- **When an actively exploited vulnerability was first found in a component you ship.** The [Actively exploited](/findings/exploited) check compares your components with CISA's Known Exploited Vulnerabilities catalogue, and says when ENISA lists the vulnerability too. Each of its findings records `awareAt`, the time of the check that found it, and the report adds a note on Article 14 (`regulatoryNote`). The lists change after you ship, so run the check on every build and [on a schedule](/ci/github-actions#keep-checking-the-latest-release), and keep the first report that shows a finding.
- **SBOM quality.** The [SBOM quality](/findings/quality) check tests the "EU legal minimum": the SBOM names the product and lists its direct dependencies, the top-level dependencies that Annex I asks for. It also scores "Completeness" against BSI TR-03183-2, the technical guideline on SBOMs from Germany's Federal Office for Information Security. `--fail-on quality:80` fails the build when the EU legal minimum fails or Completeness is below 80%.
- **Disclosure readiness.** The [Disclosure](/findings/disclosure) check looks for a `SECURITY.md` with a contact, and a `security.txt` (RFC 9116) with a contact and an expiry date in the future: a place to report vulnerabilities and to find your disclosure policy. `witnyx init` writes a `SECURITY.md` template.
- **What to fix next.** [Other known vulnerabilities](/findings/vulnerability) lists the rest of what OSV knows about your components, the most severe first, and [End of life](/findings/eol) lists components whose release has reached its end of life, or soon will.

A check that passes means that no `--fail-on` rule triggered for that SBOM at that time. It is a record of what was checked, not a statement that the product meets the Act.

## What Witnyx does not do

- It does not decide whether your product is in scope, or which class it falls in.
- It does not carry out a conformity assessment ([Article 32](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)), draw up the EU declaration of conformity ([Article 28](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)), affix the CE marking ([Article 30](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)) or write the technical documentation ([Article 31 and Annex VII](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).
- It does not assess your product's cybersecurity risks ([Article 13(2)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)) or set its support period.
- It does not file notifications. It tells you that an actively exploited vulnerability is in a component you ship. Whether it affects your product, and whether to notify it, is your decision.
- It does not give legal advice.

**See also:** [GitHub Actions](/ci/github-actions) for running the check on every build and keeping the report, [Configure .witnyx.yml](/guides/configure) for the `SECURITY.md` template, [Mark a finding "not affected"](/guides/not-affected), and [Use from an AI agent](/guides/agents) for `regulatoryNote`.

## Key dates

| Date | What happens | Source |
|---|---|---|
| 20 November 2024 | The Act is published in the Official Journal of the European Union. | [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) |
| 10 December 2024 | The Act enters into force, on the twentieth day after its publication. | [Article 71(1)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng); [European Commission](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) |
| 11 June 2026 | The rules on notifying conformity assessment bodies (Chapter IV) apply. | [Article 71(2)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) |
| 11 September 2026 | Reporting of actively exploited vulnerabilities and severe incidents (Article 14) applies, also to products already on the market. ENISA's Single Reporting Platform opens. | [Articles 69(3) and 71(2)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng); [European Commission](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) |
| 11 December 2027 | The rest of the Act applies, including the essential requirements, conformity assessment and the CE marking. | [Article 71(2)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng); [European Commission](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) |

So the reporting obligations of Article 14 have applied since 11 September 2026 ([Article 71(2)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)). A product placed on the market before 11 December 2027 has to meet the other requirements only if it is substantially modified from that date ([Article 69(2)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).
