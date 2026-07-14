# OWASP Top 10 2021 - Applicability

| Category | Controls included in this project |
|---|---|
| A01 Broken Access Control | JWT database validation, revoked-token checks, method security, role and scope authorization, 401/403 handlers. |
| A02 Cryptographic Failures | BCrypt cost 12, Base64 secret externalized by environment, short configurable access tokens, refresh rotation. |
| A03 Injection | JPA repositories/prepared parameters, SQL injection patterns, XSS validation, strict field allowlists, CSP and output JSON. |
| A04 Insecure Design | Stateless authentication, token categories, lockout, rate limiting, security event metrics and alert rules. |
| A05 Security Misconfiguration | Hardened headers, production profile, H2 console disabled in production, no default server header, explicit CORS. |
| A06 Vulnerable and Outdated Components | Maven dependency management and repeatable fixed container tags; run `mvn dependency:tree` and OWASP Dependency-Check in CI. |
| A07 Identification and Authentication Failures | Brute-force protection, rate limiting, BCrypt, token rotation and logout revocation. |
| A08 Software and Data Integrity Failures | Pin images and dependencies, protect CI credentials, verify artifacts and do not trust unsigned deployment inputs. |
| A09 Security Logging and Monitoring Failures | Structured JSON logs, trace IDs, security counters, Grafana dashboards, Prometheus alerts, ELK and CSP reports. |
| A10 SSRF | No user-controlled outbound HTTP endpoint is exposed; new outbound clients must use destination allowlists and deny private metadata networks. |

## Query checklist

- Never use `EntityManager.createQuery` or native SQL with concatenated user input.
- Use Spring Data derived queries or named `@Param` values.
- Validate IDs as positive numeric values.
- Use a database user without `DROP`, `ALTER`, `TRUNCATE`, superuser or schema-owner privileges.
- Do not log query parameters containing secrets or tokens.
