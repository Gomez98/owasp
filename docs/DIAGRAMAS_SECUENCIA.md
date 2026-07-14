# Sequence diagrams

## Register

```mermaid
sequenceDiagram
    participant C as Client
    participant F as Input/Rate filters
    participant A as AuthController
    participant S as AuthService
    participant U as UserRepository
    participant T as TokenRepository
    participant J as JwtService
    C->>F: POST /auth/register
    F->>F: SQL/XSS validation + rate limit
    F->>A: sanitized/validated request
    A->>S: register(request)
    S->>U: existsByEmail / save
    S->>J: generate access + refresh
    S->>T: save both tokens
    S-->>C: 201 token pair
```

## Login and brute-force protection

```mermaid
sequenceDiagram
    participant C as Client
    participant R as RateLimitFilter
    participant A as AuthService
    participant L as LoginAttemptService
    participant U as UserRepository
    C->>R: POST /auth/login
    R->>R: consume IP window
    R->>A: credentials
    A->>L: isBlocked(email)
    A->>U: findByEmail
    alt invalid credentials
      A->>L: loginFailed(email)
      A-->>C: 401 or 429 when locked
    else valid credentials
      A->>L: loginSucceeded(email)
      A-->>C: 200 token pair
    end
```

## Protected request

```mermaid
sequenceDiagram
    participant C as Client
    participant JF as JwtAuthenticationFilter
    participant JS as JwtService
    participant TR as TokenRepository
    participant SC as SecurityContext
    participant API as Protected API
    C->>JF: Authorization: Bearer access_token
    JF->>JS: validate signature, expiry and category
    JF->>TR: findByToken
    JF->>JF: reject revoked/expired token
    JF->>SC: principal + ROLE_ + SCOPE_ authorities
    JF->>API: continue chain
    API-->>C: 200 or 403
```

## Observability

```mermaid
flowchart LR
    APP[Spring Boot API] -->|JSON TCP 5000| LS[Logstash]
    LS --> ES[Elasticsearch]
    ES --> KB[Kibana]
    APP -->|/actuator/prometheus| PR[Prometheus]
    PR --> GF[Grafana]
    PR --> AM[Alertmanager]
    APP -->|OTLP HTTP 4318| J[Jaeger]
```
