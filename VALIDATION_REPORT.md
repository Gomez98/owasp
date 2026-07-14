# Informe de validación del entregable

Fecha: 14 de julio de 2026.

## Alineación con INSTRUCTIVO TALLER

- Se incorporó `INSTRUCTIVO TALLER/Estructura.txt`.
- Se incorporaron los 10 archivos `.txt` de flujos principales de `INSTRUCTIVO TALLER/Diagramas Secuencia`.
- Se incorporaron los 6 archivos `.txt` de pruebas OWASP de `INSTRUCTIVO TALLER/Diagramas Secuencia/Test`.
- La colección `collections/Spring Security JWT.postman_collection.json` fue reconstruida siguiendo esos flujos.
- La colección contiene 17 carpetas, 116 requests y variables automáticas para access/refresh tokens de CUSTOMER, TELLER y ADMIN.
- `collections/README.md` contiene el mapeo entre cada archivo del instructivo y su carpeta de Postman.
- Se agregó compatibilidad para ambos endpoints de refresh: `/api/v1/auth/refresh` y `/api/v1/auth/refresh-token`.

## Validaciones realizadas en el entorno de generación

- Se comprobó la estructura del proyecto y la presencia de código, pruebas, configuración, dashboards, colección Postman y documentación.
- Todos los archivos JSON fueron parseados correctamente.
- Los 70 cuerpos JSON de la colección Postman fueron parseados después de sustituir variables de colección por valores de prueba.
- Los 118 scripts JavaScript de Postman superaron `node --check`.
- Todos los archivos YAML fueron parseados correctamente.
- `pom.xml` y `logback-spring.xml` fueron parseados correctamente como XML.
- `scripts/test-security.sh` superó la validación sintáctica de Bash.
- El código Java fue analizado con el parser de `javac --release 21`; no se detectaron errores sintácticos de Java.
- Se revisaron las referencias de volúmenes y archivos usadas por Docker Compose.

## Limitación del entorno

Este entorno no tenía Maven ni Docker instalados y tampoco podía resolver dependencias de Maven Central. Por esa razón no fue posible ejecutar aquí:

```bash
mvn clean verify
docker compose config
docker compose up -d
```

Los errores mostrados por una comprobación directa con `javac` corresponden a clases externas ausentes del classpath —Spring Boot, Jakarta, JUnit, entre otras—, no a errores sintácticos detectados.

## Validación que debe ejecutarse localmente

Con Java 21, Maven y Docker Desktop disponibles:

```bash
mvn clean verify
docker compose config
docker compose --parallel 1 pull
docker compose up -d
mvn spring-boot:run
```

Después, importar y ejecutar en orden:

```text
collections/Spring Security JWT.postman_collection.json
```

También puede ejecutar `scripts/test-security.sh` y verificar:

- `http://localhost:9100/actuator/health`
- `http://localhost:9100/actuator/prometheus`
- `http://localhost:9090`
- `http://localhost:3000`
- `http://localhost:16686`
- `http://localhost:5601`
- `http://localhost:9093`
