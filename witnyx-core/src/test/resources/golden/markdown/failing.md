<!-- witnyx:release-security-check -->
## Witnyx release security check — `my-app 2.4.1`
❌ **1 actively exploited vulnerability** — build failed

| Check | Result |
|---|---|
| Actively exploited | 1 (`CVE-2021-44228` in `org.apache.logging.log4j:log4j-core 2.14.1` → fixed in `2.15.0`) |
| End of life | not checked |
| SBOM quality | not checked |
| Disclosure | not checked |
| Other known vulnerabilities | 0 |
| Assessed as not affected | 0 |

### Actively exploited
- `CVE-2021-44228` in `org.apache.logging.log4j:log4j-core 2.14.1` → upgrade to `2.15.0` (on CISA's exploited list since `2021-12-10`; used in ransomware)

> An actively exploited vulnerability is in a component you ship. If it affects your product and the product is sold in the EU, reporting under the EU Cyber Resilience Act (Article 14) may apply. This check recorded when you were made aware. This is not legal advice.

### Next steps
1. `Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)`

Checked 2026-11-14 09:12 UTC · 3 components (1 not checked: no package ID or version)

Not checked: `nested-lib 1.0.0`

Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.dev
