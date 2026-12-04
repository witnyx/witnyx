<!-- witnyx:release-security-check -->
## Witnyx release security check — `my-app 2.4.1`
✅ **No actively exploited vulnerabilities, apart from 1 assessed as not affected**

| Check | Result |
|---|---|
| Actively exploited | 0 |
| End of life | not checked |
| SBOM quality | not checked |
| Disclosure | not checked |
| Other known vulnerabilities | 0 |
| Assessed as not affected | 1 · 1 pending human review |

### Assessed as not affected
- `CVE-2021-44228` in `org.apache.logging.log4j:log4j-core 2.14.1`: `vulnerable_code_not_in_execute_path` (approved by `Jane Doe <jane@example.com>` on `2026-11-01`; expires `2027-05-01`)
- `CVE-2020-8203` in `lodash 4.17.20`: `component_not_present` (pending human review; proposed by `claude-code (agent)`; needs approvedBy from a person)

Checked 2026-11-14 09:12 UTC · 3 components (1 not checked: no package ID or version)

Not checked: `nested-lib 1.0.0`

Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.dev
