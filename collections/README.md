# Colección Postman del taller

Importe en Postman:

`collections/Spring Security JWT.postman_collection.json`

La colección contiene **17 carpetas y 116 requests**, organizados según los flujos de `INSTRUCTIVO TALLER/Diagramas Secuencia` y `INSTRUCTIVO TALLER/Diagramas Secuencia/Test`.

## Orden recomendado

1. Levante la infraestructura: `docker compose up -d`.
2. Levante la aplicación: `mvn spring-boot:run`.
3. Ejecute `00 - Preparación del taller`.
4. Ejecute las carpetas del `01` al `16` en orden.
5. Para Rate Limiting use Collection Runner. Reinicie la aplicación antes de repetir inmediatamente el escenario, porque los contadores están en memoria y conservan su ventana activa.

## Mapeo con el instructivo

| Archivo del instructivo | Carpeta Postman |
|---|---|
| Flujo de Registro de Usuario.txt | 01 - Flujo de Registro de Usuario |
| Flujo de LoginAutenticación.txt | 02 - Flujo de LoginAutenticación |
| Flujo de Refresh Token.txt | 03 - Flujo de Refresh Token |
| Flujo de Validación JWT (Request Autenticado).txt | 04 - Flujo de Validación JWT |
| Flujo de Logout.txt | 06 - Flujo de Logout |
| Flujo de Bloqueo de Cuenta (Brute Force Protection).txt | 07 - Flujo de Bloqueo de Cuenta |
| A07 Rate Limiting y Test.txt | 08 - A07 Rate Limiting y Test |
| A03 XSS - Detección y Test.txt | 09 - A03 XSS - Detección y Test |
| A03 SQL Injection - Detección y Test.txt | 10 - A03 SQL Injection - Detección y Test |
| A05 Security Headers y Test.txt | 11 - A05 Security Headers y CSP Test |
| Flujo de Observabilidad (Métricas → Prometheus → Alertmanager).txt | 12 - Flujo de Observabilidad |
| Flujo Completo de Distributed Tracing (OpenTelemetry → Jaeger).txt | 13 - Distributed Tracing |
| Flujo Completo de ELK Stack.txt | 14 - ELK Stack |
| Flujo de Configuración y Datasources de Grafana.txt | 15 - Grafana y Datasources |
| Integration Test Auth Service Security.txt | 16 - Integration Test Auth Service Security |

La carpeta `05 - Autorización por roles y scopes` complementa los flujos con las validaciones de permisos ADMIN, TELLER y CUSTOMER solicitadas en el taller.

## Variables principales

- `baseUrl`: `http://localhost:9100`
- `prometheusUrl`: `http://localhost:9090`
- `alertmanagerUrl`: `http://localhost:9093`
- `grafanaUrl`: `http://localhost:3000`
- `jaegerUrl`: `http://localhost:16686`
- `elasticsearchUrl`: `http://localhost:9200`
- `logstashUrl`: `http://localhost:9600`
- `kibanaUrl`: `http://localhost:5601`

Los tokens de cada rol se guardan automáticamente como variables de colección.
