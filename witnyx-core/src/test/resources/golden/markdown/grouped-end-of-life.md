<!-- witnyx:release-security-check -->
## Witnyx release security check — `my-app 2.4.1`
✅ **No actively exploited vulnerabilities found**

| Check | Result |
|---|---|
| Actively exploited | 0 |
| End of life | 6 components past end of life |
| SBOM quality | not checked |
| Disclosure | not checked |
| Other known vulnerabilities | 0 |
| Assessed as not affected | 0 |

### End of life
- `Spring Boot 3.1` reached end of life on `2024-05-18` → upgrade to `3.5.7` (`org.springframework.boot:spring-boot 3.1.12`)
- `Spring Framework 6.0` reached end of life on `2024-06-30` → upgrade to `7.0.10` (`org.springframework:spring-aop 6.0.23`, `org.springframework:spring-beans 6.0.23`, `org.springframework:spring-context 6.0.23` and 2 more)

Checked 2026-11-14 09:12 UTC · 3 components

Not checked: `nested-lib 1.0.0`

Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.dev
