# PROJECT SPRING SECURITY - OWASP Top 10 + Observabilidad

Proyecto basado en la rama `feature/observability-tools` de `femero/PROJECT_SPRING_SECURITY`, conservando el paquete real `com.programandoenjava.jwt` y ampliándolo con autenticación JWT, autorización por scopes, controles OWASP y el stack completo de observabilidad.

## 1. Requisitos

- Java 21.
- Maven 3.9 recomendado.
- Docker Desktop con Docker Compose v2.
- Postman opcional.
- Puertos libres: `9100`, `3000`, `5601`, `9090`, `9093`, `9200`, `16686`, `4317`, `4318`, `5000`.

No se requieren credenciales de GitHub Copilot para ejecutar el proyecto. Copilot solo era una herramienta sugerida en el instructivo; nunca deben compartirse usuarios o contraseñas en el repositorio.

## 2. Funcionalidad incluida

### Autenticación y autorización

- `POST /api/v1/auth/register`: registra y genera access/refresh token.
- `POST /api/v1/auth/login`: autentica, rota tokens y reinicia intentos fallidos.
- `POST /api/v1/auth/refresh` y `POST /api/v1/auth/refresh-token`: validan refresh token en JWT y base de datos, revocan tokens anteriores y entregan un par nuevo. El segundo path conserva compatibilidad con el instructivo y la colección base.
- `POST /api/v1/auth/logout`: revoca y expira el access token.
- `GET /api/v1/protected/me`: prueba de request autenticado.
- Endpoints de cuentas protegidos por scopes.

| Rol | Scopes |
|---|---|
| ADMIN | accounts:read, accounts:write, transfers:create, beneficiaries:manage |
| TELLER | accounts:read, accounts:write, transfers:create |
| CUSTOMER | accounts:read |

### Seguridad OWASP

- BCrypt con factor 12.
- JWT stateless con categoría ACCESS/REFRESH, firma, expiración y JTI.
- Verificación de que cada token exista en BD y no esté revocado ni expirado.
- Fuerza bruta: 5 intentos fallidos y bloqueo por 15 minutos, configurable.
- Rate limiting por IP:
  - Login: 20 solicitudes por minuto.
  - Registro: 5 solicitudes por hora.
- Headers `X-RateLimit-Limit`, `X-RateLimit-Remaining` y `X-RateLimit-Reset`.
- Detección de SQL Injection y XSS en JSON, query parameters y tokens.
- Bloqueo temporal de IP tras tres eventos sospechosos.
- Validaciones específicas para email, nombre, password, role, token e ID.
- Consultas Spring Data/JPA parametrizadas y auditoría mediante `StatementInspector`.
- CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COEP/COOP/CORP y cache-control.
- CSP report endpoint: `POST /api/v1/security/csp-report`.
- HSTS solo se habilita en producción y sobre HTTPS.

## 3. Ejecutar la aplicación

```bash
mvn clean verify
mvn spring-boot:run
```

La API estará en `http://localhost:9100`.

Comprobaciones rápidas:

```bash
curl http://localhost:9100/actuator/health
curl http://localhost:9100/actuator/prometheus
```

### Registro

```bash
curl -X POST http://localhost:9100/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "name":"Juan Perez",
    "email":"juan@example.com",
    "password":"Password123!",
    "role":"CUSTOMER"
  }'
```

### Login

```bash
curl -X POST http://localhost:9100/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"juan@example.com","password":"Password123!"}'
```

### Endpoint protegido

```bash
curl http://localhost:9100/api/v1/protected/me \
  -H "Authorization: Bearer ACCESS_TOKEN"
```

### Refresh y logout

```bash
curl -X POST http://localhost:9100/api/v1/auth/refresh \
  -H "Authorization: Bearer REFRESH_TOKEN"

curl -X POST http://localhost:9100/api/v1/auth/logout \
  -H "Authorization: Bearer ACCESS_TOKEN"
```

## 4. Ejecutar observabilidad

Primero inicie la infraestructura y después la aplicación Java:

```bash
docker compose --parallel 1 pull
docker compose up -d
docker compose ps
mvn spring-boot:run
```

En Windows, `host.docker.internal:9100` permite que Prometheus, ejecutándose en Docker, consulte la aplicación levantada en el host.

| Herramienta | URL | Credenciales |
|---|---|---|
| API | http://localhost:9100 | JWT |
| Actuator | http://localhost:9100/actuator | sin login en laboratorio |
| Prometheus | http://localhost:9090 | - |
| Grafana | http://localhost:3000 | admin / admin |
| Alertmanager | http://localhost:9093 | - |
| Kibana | http://localhost:5601 | - |
| Elasticsearch | http://localhost:9200 | - |
| Jaeger | http://localhost:16686 | - |

Grafana carga automáticamente:

1. **Spring Boot + JVM Metrics**.
2. **Authentication, JWT and Security**.
3. **Alerts and Availability**.

Para Kibana, siga `kibana/README.md` y cree el data view `spring-boot-logs-*`.

## 5. Métricas personalizadas

Prometheus convierte los puntos del nombre Micrometer en guiones bajos:

```promql
auth_login_success_total
auth_login_failure_total
auth_registration_success_total
jwt_token_generated_total
jwt_token_validated_total
jwt_token_invalid_total
jwt_token_revoked_total
jwt_refresh_token_generated_total
jwt_refresh_token_used_total
security_access_unauthorized_total
security_access_forbidden_total
security_credentials_invalid_total
security_account_lockout_total
security_rate_limit_exceeded_total
security_xss_detected_total
security_sql_injection_detected_total
security_csp_violation_total
```

Ejemplos:

```promql
rate(auth_login_failure_total[5m]) * 60
(auth_login_success_total / clamp_min(auth_login_success_total + auth_login_failure_total, 1)) * 100
histogram_quantile(0.95, sum(rate(http_server_requests_seconds_bucket[5m])) by (le))
```

## 6. Traces y logs

- Spring Boot envía traces OTLP a `http://localhost:4318/v1/traces`.
- Cada respuesta funcional incluye `X-Trace-Id`, `X-Span-Id` cuando existe un span y `X-Request-Id`.
- Los mismos IDs se agregan al MDC.
- Logback escribe consola, `logs/jwt-spring-security.json` y Logstash TCP `localhost:5000`.
- En Jaeger seleccione el servicio `jwt-spring-security` después de generar tráfico.

## 7. Alertas

Las reglas están en `prometheus/alert_rules.yml`:

- Servicio caído.
- JVM heap/CPU alto.
- Alta tasa de login fallido.
- Bloqueos de cuenta.
- JWT inválidos y HTTP 401.
- Intentos SQL Injection/XSS.
- Violaciones repetidas de rate limit.
- Errores HTTP 5xx y latencia p95.

`alertmanager/alertmanager.yml` contiene un webhook de laboratorio. Reemplace la URL por webhook.site, Teams, Slack o su plataforma de incidentes.

Recargar Prometheus:

```bash
curl -X POST http://localhost:9090/-/reload
```

## 8. Pruebas

```bash
mvn clean verify
mvn test -Dtest=RateLimitServiceTest
mvn test -Dtest=LoginAttemptServiceTest
mvn test -Dtest=InputValidationServiceTest
mvn test -Dtest=AuthFlowIntegrationTest
mvn test -Dtest=SecurityHeadersIntegrationTest
```

Reporte JaCoCo: `target/site/jacoco/index.html`.

Pruebas manuales:

```bash
./scripts/test-security.sh
```

PowerShell:

```powershell
.\scripts\test-security.ps1
```

La colección Postman completa está en `collections/Spring Security JWT.postman_collection.json`.

La carpeta original `INSTRUCTIVO TALLER/` fue incorporada al ZIP con sus 10 flujos principales y los 6 escenarios de la subcarpeta `Diagramas Secuencia/Test`. La colección tiene carpetas con los mismos nombres funcionales y un mapeo detallado en `collections/README.md`.

## 9. Orden de filtros

1. `TraceIdFilter`: correlación.
2. `SecurityHeadersFilter`: headers incluso en respuestas de error.
3. `InputValidationFilter`: SQL Injection/XSS y bloqueo de IP.
4. `RateLimitFilter`: límites por IP.
5. `JwtAuthenticationFilter`: firma, expiración, categoría y estado en BD.
6. Spring Method Security: roles y scopes.

## 10. Producción

```bash
export SPRING_PROFILES_ACTIVE=prod
export DB_URL=jdbc:postgresql://localhost:5432/securitydb
export DB_USERNAME=security_app
export DB_PASSWORD='...'
export JWT_SECRET_KEY='BASE64_DE_32_BYTES_O_MAS'
mvn spring-boot:run
```

- Use HTTPS real antes de habilitar HSTS.
- Cree un usuario PostgreSQL con permisos mínimos sobre las tablas necesarias.
- No use H2 ni `ddl-auto=create-drop` en producción.
- No guarde `.env`, passwords, JWT o payloads maliciosos completos en Git/logs.
- Ajuste CORS a los dominios reales.
- Cambie `admin/admin` de Grafana.
- Fije y actualice versiones de imágenes mediante un proceso de parcheo probado.

## 11. Documentación adicional

- `docs/DIAGRAMAS_SECUENCIA.md`.
- `docs/OWASP_TOP_10_APLICABILIDAD.md`.
- `.github/copilot-instructions.md`.
