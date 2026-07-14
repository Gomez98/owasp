package com.programandoenjava.jwt.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.programandoenjava.jwt.exception.SqlInjectionDetectedException;
import com.programandoenjava.jwt.exception.XssDetectedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class InputValidationServiceTest {
    private InputValidationService service;

    @BeforeEach
    void setUp() {
        service = new InputValidationService(3, 30);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "<script>alert('XSS')</script>",
            "javascript:alert(1)",
            "<img src=x onerror=alert(1)>",
            "<svg onload=alert(1)>",
            "%3Cscript%3Ealert(1)%3C/script%3E"
    })
    void detectsXss(String value) {
        assertThat(service.containsXss(value)).isTrue();
        assertThatThrownBy(() -> service.validateField("name", value))
                .isInstanceOf(XssDetectedException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "' OR '1'='1",
            "admin'--",
            "'; DROP TABLE users--",
            "1' UNION SELECT * FROM users--",
            "'; EXEC xp_cmdshell('dir')--"
    })
    void detectsSqlInjection(String value) {
        assertThat(service.containsSqlInjection(value)).isTrue();
        assertThatThrownBy(() -> service.validateField("email", value))
                .isInstanceOf(SqlInjectionDetectedException.class);
    }

    @Test
    void acceptsValidInternationalNameAndEmail() {
        service.validateField("name", "María O'Brien-Smith");
        service.validateField("email", "maria.test@example.com");
        assertThat(service.containsXss("normal text")).isFalse();
        assertThat(service.containsSqlInjection("normal text")).isFalse();
    }

    @Test
    void rejectsSqlControlCharactersInPasswords() {
        assertThatThrownBy(() -> service.validateField("password", "Secure'Password1!"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("SQL control characters");
    }

    @Test
    void blocksClientAfterConfiguredSuspiciousAttempts() {
        service.recordSuspiciousAttempt("10.0.0.1");
        service.recordSuspiciousAttempt("10.0.0.1");
        assertThat(service.isClientBlocked("10.0.0.1")).isFalse();
        service.recordSuspiciousAttempt("10.0.0.1");
        assertThat(service.isClientBlocked("10.0.0.1")).isTrue();
    }
}
