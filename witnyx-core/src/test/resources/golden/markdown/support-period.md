<!-- witnyx:release-security-check -->
## Witnyx release security check — `my-app 2.4.1`
❌ **Build failed:** `--fail-on eol`

| Check | Result |
|---|---|
| Actively exploited | 0 |
| End of life | 1 component past end of life · 1 component reaches end of life within 90 days · 2 components end before the support period (`2031-12`) |
| SBOM quality | not checked |
| Disclosure | not checked |
| Other known vulnerabilities | 0 |
| Assessed as not affected | 0 |

### End of life
- `Spring Framework 6.0` reached end of life on `2024-06-30` → upgrade to `7.0.10` (`org.springframework:spring-core 6.0.23`)
- `Example Framework 3` reaches end of life on `2027-01-31` (`com.example:example-core 3.2.1`)
- `Hibernate ORM 6.6` reaches end of life on `2030-04-30`, before the support period ends (`org.hibernate.orm:hibernate-core 6.6.4`)
- `Jackson 2.19` reaches end of life on `2029-06-30`, before the support period ends (`com.fasterxml.jackson.core:jackson-databind 2.19.1`)

**Support period until `2031-12`.** Compared 14 of 212 components: 4 end before the support period ends. The other 198 could not be compared.

Checked 2026-11-14 09:12 UTC · 212 components

Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.dev
