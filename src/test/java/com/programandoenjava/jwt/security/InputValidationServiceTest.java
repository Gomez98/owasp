package com.programandoenjava.jwt.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.programandoenjava.jwt.exception.SqlInjectionDetectedException;
import com.programandoenjava.jwt.exception.XssDetectedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("InputValidationService security tests")
class InputValidationServiceTest {

    private InputValidationService service;

    @BeforeEach
    void setUp() {
        service = new InputValidationService(3, 30);
    }

    @ParameterizedTest(name = "[{index}] Detecta XSS: {0}")
    @ValueSource(strings = {
            "<script>alert('XSS')</script>",
            "<ScRiPt>alert('XSS')</ScRiPt>",
            "javascript:alert('XSS')",
            "<img src=x onerror=alert('XSS')>",
            "<iframe src=\"javascript:alert('XSS')\"></iframe>",
            "<svg onload=alert('XSS')>",
            "<body onload=alert('XSS')>",
            "eval(alert('XSS'))",
            "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "\\x3cscript\\x3ealert(1)"
    })
    @DisplayName("Debe detectar patrones XSS")
    void detectsXss(String maliciousValue) {
        assertThat(service.containsXss(maliciousValue)).isTrue();
        assertThat(service.detectXssPatterns(maliciousValue)).isNotEmpty();

        assertThatThrownBy(
                () -> service.validateField("name", maliciousValue)
        )
                .isInstanceOf(XssDetectedException.class);
    }

    @ParameterizedTest(name = "[{index}] Detecta SQL Injection: {0}")
    @ValueSource(strings = {
            "' OR '1'='1",
            "' OR '1'='1'",
            "' OR 1=1--",
            "admin'--",
            "'; DROP TABLE users--",
            "1' UNION SELECT * FROM users--",
            "' UNION SELECT NULL, username, password FROM users--",
            "'; EXEC xp_cmdshell('dir')--",
            "1'; WAITFOR DELAY '00:00:05'--",
            "%27%20OR%20%271%27%3D%271"
    })
    @DisplayName("Debe detectar patrones SQL Injection")
    void detectsSqlInjection(String maliciousValue) {
        assertThat(service.containsSqlInjection(maliciousValue)).isTrue();
        assertThat(service.detectSqlPatterns(maliciousValue)).isNotEmpty();

        assertThatThrownBy(
                () -> service.validateField("email", maliciousValue)
        )
                .isInstanceOf(SqlInjectionDetectedException.class);
    }

    @Test
    @DisplayName("Debe sanitizar contenido antes de escribirlo en logs")
    void sanitizesDangerousContentForLogs() {
        String malicious = "<script>alert(\"XSS\")</script>\r\n";

        String sanitized = service.sanitizeForLog(malicious);

        assertThat(sanitized)
                .doesNotContain("<")
                .doesNotContain(">")
                .doesNotContain("\r")
                .doesNotContain("\n")
                .contains("&lt;script&gt;")
                .contains("&quot;");
    }

    @Test
    @DisplayName("Debe permitir un nombre internacional válido")
    void acceptsValidInternationalName() {
        assertThatCode(
                () -> service.validateField(
                        "name",
                        "John O'Brien-Smith"
                )
        ).doesNotThrowAnyException();

        assertThatCode(
                () -> service.validateField(
                        "name",
                        "María José Pérez"
                )
        ).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Debe permitir un email válido")
    void acceptsValidEmail() {
        assertThatCode(
                () -> service.validateField(
                        "email",
                        "john.doe@example.com"
                )
        ).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Debe permitir una contraseña segura")
    void acceptsSafePassword() {
        assertThatCode(
                () -> service.validateField(
                        "password",
                        "SecureP@ssw0rd!"
                )
        ).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Debe rechazar etiquetas HTML en contraseñas")
    void rejectsHtmlTagsInPasswords() {
        assertThatThrownBy(
                () -> service.validateField(
                        "password",
                        "Password<script>123"
                )
        )
                .isInstanceOf(XssDetectedException.class);
    }

    @Test
    @DisplayName("Debe rechazar caracteres de control SQL en contraseñas")
    void rejectsSqlControlCharactersInPasswords() {
        assertThatThrownBy(
                () -> service.validateField(
                        "password",
                        "Password123'; DROP TABLE users--"
                )
        )
                .isInstanceOf(SqlInjectionDetectedException.class);
    }

    @Test
    @DisplayName("Debe bloquear al cliente después de tres intentos sospechosos")
    void blocksClientAfterConfiguredSuspiciousAttempts() {
        String clientIp = "192.0.2.10";

        assertThat(service.isClientBlocked(clientIp)).isFalse();

        service.recordSuspiciousAttempt(clientIp);
        service.recordSuspiciousAttempt(clientIp);

        assertThat(service.isClientBlocked(clientIp)).isFalse();

        service.recordSuspiciousAttempt(clientIp);

        assertThat(service.isClientBlocked(clientIp)).isTrue();
    }

    @Test
    @DisplayName("Debe mantener contadores independientes por dirección IP")
    void tracksSuspiciousAttemptsIndependently() {
        String blockedIp = "192.0.2.20";
        String safeIp = "192.0.2.21";

        for (int attempt = 0; attempt < 3; attempt++) {
            service.recordSuspiciousAttempt(blockedIp);
        }

        service.recordSuspiciousAttempt(safeIp);

        assertThat(service.isClientBlocked(blockedIp)).isTrue();
        assertThat(service.isClientBlocked(safeIp)).isFalse();
    }
}