# Project instructions

## Architecture
Keep the packages separated by responsibility:
- `auth/`, `account/`, `csp/`: application and inbound adapters.
- `user/`, `token/`: domain persistence model.
- `security/`: security services and filters.
- `metrics/`, `observability/`: observability concerns.
- `config/`: Spring configuration only.

## Stack
- Java 21 and Spring Boot 3.
- Spring Security with stateless JWT.
- Maven, JPA, H2 for development and PostgreSQL for production.
- Micrometer, Prometheus, OpenTelemetry, Jaeger, ELK, Grafana and Alertmanager.

## Rules
- Never log passwords, JWT values or full malicious payloads.
- Never concatenate user input into SQL or JPQL.
- Preserve the filter order: trace/headers, input protection, rate limit, JWT authentication.
- Use prepared statements/repository parameters and least-privileged database users.
- Add tests for every new authorization rule or security control.
