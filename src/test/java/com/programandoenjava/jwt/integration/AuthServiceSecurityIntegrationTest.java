package com.programandoenjava.jwt.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.programandoenjava.jwt.auth.AuthService;
import com.programandoenjava.jwt.auth.dto.AuthRequest;
import com.programandoenjava.jwt.auth.dto.RegisterRequest;
import com.programandoenjava.jwt.exception.AccountLockedException;
import com.programandoenjava.jwt.exception.InvalidCredentialsException;
import com.programandoenjava.jwt.exception.SqlInjectionDetectedException;
import com.programandoenjava.jwt.security.LoginAttemptService;
import com.programandoenjava.jwt.token.TokenRepository;
import com.programandoenjava.jwt.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest(properties = {
        "application.security.brute-force.max-attempts=5",
        "application.security.brute-force.lockout-minutes=15"
})
@ActiveProfiles("test")
@DisplayName("AuthService security integration tests")
class AuthServiceSecurityIntegrationTest {

    private static final String TEST_EMAIL =
            "security-test@example.com";

    private static final String SECOND_EMAIL =
            "security-second@example.com";

    private static final String PASSWORD =
            "SecurePassword123!";

    @Autowired
    private AuthService authService;

    @Autowired
    private LoginAttemptService loginAttemptService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TokenRepository tokenRepository;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();

        loginAttemptService.resetAttempts(TEST_EMAIL);
        loginAttemptService.resetAttempts(SECOND_EMAIL);

        registerUser(
                "Security Test User",
                TEST_EMAIL
        );
    }

    @Test
    @DisplayName("Debe rechazar un email con formato inválido")
    void rejectsInvalidEmailFormat() {
        AuthRequest request = new AuthRequest(
                "invalid-email",
                PASSWORD
        );

        assertThatThrownBy(
                () -> authService.authenticate(request)
        )
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Invalid email format");
    }

    @Test
    @DisplayName("Debe detectar SQL Injection antes de consultar la BD")
    void detectsSqlInjectionBeforeDatabaseQuery() {
        AuthRequest request = new AuthRequest(
                "admin'--",
                PASSWORD
        );

        assertThatThrownBy(
                () -> authService.authenticate(request)
        )
                .isInstanceOf(
                        SqlInjectionDetectedException.class
                );
    }

    @Test
    @DisplayName("Debe bloquear después de cinco credenciales inválidas")
    void blocksAfterFiveFailedLogins() {
        for (int attempt = 1; attempt <= 5; attempt++) {
            assertThatThrownBy(
                    () -> authService.authenticate(
                            new AuthRequest(
                                    TEST_EMAIL,
                                    "WrongPassword1!"
                            )
                    )
            )
                    .isInstanceOf(
                            InvalidCredentialsException.class
                    );
        }

        assertThat(loginAttemptService.getAttempts(TEST_EMAIL))
                .isEqualTo(5);
        assertThat(loginAttemptService.isBlocked(TEST_EMAIL))
                .isTrue();

        assertThatThrownBy(
                () -> authService.authenticate(
                        new AuthRequest(
                                TEST_EMAIL,
                                PASSWORD
                        )
                )
        )
                .isInstanceOf(AccountLockedException.class)
                .hasMessageContaining("temporarily locked");
    }

    @Test
    @DisplayName("Debe resetear el contador después de login exitoso")
    void resetsAttemptsAfterSuccessfulLogin() {
        for (int attempt = 0; attempt < 3; attempt++) {
            assertThatThrownBy(
                    () -> authService.authenticate(
                            new AuthRequest(
                                    TEST_EMAIL,
                                    "WrongPassword1!"
                            )
                    )
            )
                    .isInstanceOf(
                            InvalidCredentialsException.class
                    );
        }

        assertThat(loginAttemptService.getAttempts(TEST_EMAIL))
                .isEqualTo(3);

        var tokenResponse = authService.authenticate(
                new AuthRequest(
                        TEST_EMAIL,
                        PASSWORD
                )
        );

        assertThat(tokenResponse).isNotNull();
        assertThat(tokenResponse.accessToken()).isNotBlank();
        assertThat(tokenResponse.refreshToken()).isNotBlank();

        assertThat(loginAttemptService.getAttempts(TEST_EMAIL))
                .isZero();
        assertThat(loginAttemptService.isBlocked(TEST_EMAIL))
                .isFalse();
    }

    @Test
    @DisplayName("Debe mantener contadores independientes por usuario")
    void tracksFailedAttemptsIndependently() {
        registerUser(
                "Second Security User",
                SECOND_EMAIL
        );

        for (int attempt = 0; attempt < 4; attempt++) {
            attemptInvalidLogin(TEST_EMAIL);
        }

        for (int attempt = 0; attempt < 2; attempt++) {
            attemptInvalidLogin(SECOND_EMAIL);
        }

        assertThat(loginAttemptService.getAttempts(TEST_EMAIL))
                .isEqualTo(4);
        assertThat(loginAttemptService.isBlocked(TEST_EMAIL))
                .isFalse();

        assertThat(loginAttemptService.getAttempts(SECOND_EMAIL))
                .isEqualTo(2);
        assertThat(loginAttemptService.isBlocked(SECOND_EMAIL))
                .isFalse();
    }

    private void registerUser(
            String name,
            String email
    ) {
        authService.register(
                new RegisterRequest(
                        name,
                        email,
                        PASSWORD,
                        "CUSTOMER"
                )
        );
    }

    private void attemptInvalidLogin(String email) {
        assertThatThrownBy(
                () -> authService.authenticate(
                        new AuthRequest(
                                email,
                                "WrongPassword1!"
                        )
                )
        )
                .isInstanceOf(
                        InvalidCredentialsException.class
                );
    }
}