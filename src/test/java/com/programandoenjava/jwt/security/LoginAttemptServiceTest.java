package com.programandoenjava.jwt.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.programandoenjava.jwt.metrics.MetricsService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
@DisplayName("LoginAttemptService tests")
class LoginAttemptServiceTest {

    private static final int MAX_ATTEMPTS = 5;
    private static final int LOCKOUT_MINUTES = 15;

    @Mock
    private MetricsService metricsService;

    private LoginAttemptService service;

    @BeforeEach
    void setUp() {
        service = new LoginAttemptService(
                MAX_ATTEMPTS,
                LOCKOUT_MINUTES,
                metricsService
        );
    }

    @Test
    @DisplayName("No debe bloquear con menos de cinco intentos")
    void doesNotBlockBeforeMaximumAttempts() {
        String email = "user@example.com";

        for (int attempt = 0; attempt < 4; attempt++) {
            service.loginFailed(email);
        }

        assertThat(service.getAttempts(email)).isEqualTo(4);
        assertThat(service.isBlocked(email)).isFalse();

        verify(metricsService, never()).accountLocked();
    }

    @Test
    @DisplayName("Debe bloquear en el quinto intento fallido")
    void blocksAtMaximumAttempts() {
        String email = "blocked@example.com";

        for (int attempt = 0; attempt < 5; attempt++) {
            service.loginFailed(email);
        }

        assertThat(service.getAttempts(email)).isEqualTo(5);
        assertThat(service.isBlocked(email)).isTrue();
        assertThat(service.getRemainingMinutes(email))
                .isBetween(1, 15);

        verify(metricsService, times(1)).accountLocked();
    }

    @Test
    @DisplayName("No debe volver a incrementar mientras la cuenta está bloqueada")
    void doesNotIncrementWhileAccountIsBlocked() {
        String email = "blocked@example.com";

        for (int attempt = 0; attempt < 5; attempt++) {
            service.loginFailed(email);
        }

        service.loginFailed(email);
        service.loginFailed(email);

        assertThat(service.getAttempts(email)).isEqualTo(5);
        verify(metricsService, times(1)).accountLocked();
    }

    @Test
    @DisplayName("Debe resetear intentos después de un login exitoso")
    void resetsAttemptsAfterSuccessfulLogin() {
        String email = "success@example.com";

        service.loginFailed(email);
        service.loginFailed(email);
        service.loginFailed(email);

        assertThat(service.getAttempts(email)).isEqualTo(3);

        service.loginSucceeded(email);

        assertThat(service.getAttempts(email)).isZero();
        assertThat(service.isBlocked(email)).isFalse();
    }

    @Test
    @DisplayName("Debe permitir resetear intentos manualmente")
    void resetsAttemptsManually() {
        String email = "manual@example.com";

        for (int attempt = 0; attempt < 5; attempt++) {
            service.loginFailed(email);
        }

        assertThat(service.isBlocked(email)).isTrue();

        service.resetAttempts(email);

        assertThat(service.getAttempts(email)).isZero();
        assertThat(service.isBlocked(email)).isFalse();
    }

    @Test
    @DisplayName("Debe llevar contadores independientes por usuario")
    void tracksUsersIndependently() {
        String email1 = "user1@example.com";
        String email2 = "user2@example.com";

        for (int attempt = 0; attempt < 4; attempt++) {
            service.loginFailed(email1);
        }

        for (int attempt = 0; attempt < 5; attempt++) {
            service.loginFailed(email2);
        }

        assertThat(service.getAttempts(email1)).isEqualTo(4);
        assertThat(service.isBlocked(email1)).isFalse();

        assertThat(service.getAttempts(email2)).isEqualTo(5);
        assertThat(service.isBlocked(email2)).isTrue();
    }

    @Test
    @DisplayName("Debe normalizar mayúsculas y espacios del email")
    void normalizesEmailBeforeTracking() {
        service.loginFailed("  USER@EXAMPLE.COM ");

        assertThat(service.getAttempts("user@example.com"))
                .isEqualTo(1);
    }
}