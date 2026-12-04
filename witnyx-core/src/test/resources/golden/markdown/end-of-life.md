<!-- witnyx:release-security-check -->
## Witnyx release security check — `my-app 2.4.1`
❌ **Build failed:** `--fail-on eol`

| Check | Result |
|---|---|
| Actively exploited | 0 |
| End of life | 1 component past end of life · 1 component reaches end of life within 90 days |
| SBOM quality | not checked |
| Disclosure | not checked |
| Other known vulnerabilities | 0 |
| Assessed as not affected | 0 |

### End of life
- `Spring Framework 6.0` reached end of life on `2024-06-30` → upgrade to `7.0.10` (`org.springframework:spring-core 6.0.23`)
- `Example Framework 3` reaches end of life on `2027-01-31` (`com.example:example-core 3.2.1`)

Checked 2026-11-14 09:12 UTC · 3 components

Not checked: `nested-lib 1.0.0`

Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.dev
