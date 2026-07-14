package com.programandoenjava.jwt.integration;

import static org.hamcrest.Matchers.containsString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.programandoenjava.jwt.security.LoginAttemptService;
import com.programandoenjava.jwt.token.TokenRepository;
import com.programandoenjava.jwt.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "application.security.rate-limit.enabled=false",
        "application.security.brute-force.max-attempts=5",
        "application.security.brute-force.lockout-minutes=15"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Brute force protection integration tests")
class BruteForceProtectionIntegrationTest {

    private static final String EMAIL =
            "lockout@example.com";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private LoginAttemptService loginAttemptService;

    @BeforeEach
    void setUp() throws Exception {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
        loginAttemptService.resetAttempts(EMAIL);

        mockMvc.perform(
                post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Lockout User",
                                  "email": "lockout@example.com",
                                  "password": "Password123!",
                                  "role": "CUSTOMER"
                                }
                                """)
        ).andExpect(status().isCreated());
    }

    @Test
    @DisplayName("Debe bloquear la cuenta después de cinco fallos")
    void locksAccountAfterFiveFailedLogins() throws Exception {
        for (int attempt = 1; attempt <= 5; attempt++) {
            performLogin("WrongPassword1!")
                    .andExpect(status().isUnauthorized());
        }

        assertThat(loginAttemptService.getAttempts(EMAIL))
                .isEqualTo(5);
        assertThat(loginAttemptService.isBlocked(EMAIL))
                .isTrue();

        performLogin("Password123!")
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.status").value(429))
                .andExpect(jsonPath(
                        "$.message",
                        containsString("temporarily locked")
                ));
    }

    @Test
    @DisplayName("Debe resetear intentos después de un login exitoso")
    void resetsAttemptsAfterSuccessfulLogin() throws Exception {
        for (int attempt = 0; attempt < 3; attempt++) {
            performLogin("WrongPassword1!")
                    .andExpect(status().isUnauthorized());
        }

        assertThat(loginAttemptService.getAttempts(EMAIL))
                .isEqualTo(3);

        performLogin("Password123!")
                .andExpect(status().isOk());

        assertThat(loginAttemptService.getAttempts(EMAIL))
                .isZero();
        assertThat(loginAttemptService.isBlocked(EMAIL))
                .isFalse();
    }

    private org.springframework.test.web.servlet.ResultActions performLogin(
            String password
    ) throws Exception {
        String body = """
                {
                  "email": "lockout@example.com",
                  "password": "%s"
                }
                """.formatted(password);

        return mockMvc.perform(
                post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body)
        );
    }
}