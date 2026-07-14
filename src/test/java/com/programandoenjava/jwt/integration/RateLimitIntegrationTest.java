package com.programandoenjava.jwt.integration;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.programandoenjava.jwt.security.LoginAttemptService;
import com.programandoenjava.jwt.security.RateLimitService;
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
        "application.security.rate-limit.enabled=true",
        "application.security.rate-limit.login.max-requests=5",
        "application.security.rate-limit.login.window-seconds=60",
        "application.security.rate-limit.register.max-requests=5",
        "application.security.rate-limit.register.window-seconds=3600"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Rate limiting integration tests")
class RateLimitIntegrationTest {

    private static final String LOGIN_IP = "198.51.100.10";
    private static final String FIRST_IP = "198.51.100.20";
    private static final String SECOND_IP = "198.51.100.21";
    private static final String REGISTER_IP = "198.51.100.30";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RateLimitService rateLimitService;

    @Autowired
    private LoginAttemptService loginAttemptService;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private UserRepository userRepository;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();

        rateLimitService.reset("login:" + LOGIN_IP);
        rateLimitService.reset("login:" + FIRST_IP);
        rateLimitService.reset("login:" + SECOND_IP);
        rateLimitService.reset("register:" + REGISTER_IP);

        loginAttemptService.resetAttempts(
                "rate-limit@example.com"
        );
        loginAttemptService.resetAttempts(
                "first-ip@example.com"
        );
        loginAttemptService.resetAttempts(
                "second-ip@example.com"
        );
    }

    @Test
    @DisplayName("Debe permitir cinco logins y bloquear el sexto")
    void allowsFiveLoginsAndBlocksTheSixth() throws Exception {
        for (int request = 1; request <= 5; request++) {
            performLogin(
                    LOGIN_IP,
                    "rate-limit@example.com"
            )
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(
                            "X-RateLimit-Limit",
                            "5"
                    ))
                    .andExpect(header().string(
                            "X-RateLimit-Remaining",
                            String.valueOf(5 - request)
                    ))
                    .andExpect(header().exists(
                            "X-RateLimit-Reset"
                    ));
        }

        performLogin(
                LOGIN_IP,
                "rate-limit@example.com"
        )
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(
                        "X-RateLimit-Limit",
                        "5"
                ))
                .andExpect(header().string(
                        "X-RateLimit-Remaining",
                        "0"
                ))
                .andExpect(header().exists(
                        "X-RateLimit-Reset"
                ));
    }

    @Test
    @DisplayName("Debe llevar límites independientes por IP")
    void tracksDifferentIpsIndependently() throws Exception {
        for (int request = 0; request < 5; request++) {
            performLogin(
                    FIRST_IP,
                    "first-ip@example.com"
            ).andExpect(status().isUnauthorized());
        }

        performLogin(
                FIRST_IP,
                "first-ip@example.com"
        )
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(
                        "X-RateLimit-Remaining",
                        "0"
                ));

        performLogin(
                SECOND_IP,
                "second-ip@example.com"
        )
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        "X-RateLimit-Limit",
                        "5"
                ))
                .andExpect(header().string(
                        "X-RateLimit-Remaining",
                        "4"
                ));
    }

    @Test
    @DisplayName("Debe limitar el registro a cinco solicitudes por IP")
    void limitsRegistrationRequestsPerIp() throws Exception {
        for (int request = 1; request <= 5; request++) {
            performRegister(
                    REGISTER_IP,
                    "register-" + request + "@example.com"
            )
                    .andExpect(status().isCreated())
                    .andExpect(header().string(
                            "X-RateLimit-Limit",
                            "5"
                    ))
                    .andExpect(header().string(
                            "X-RateLimit-Remaining",
                            String.valueOf(5 - request)
                    ));
        }

        performRegister(
                REGISTER_IP,
                "register-6@example.com"
        )
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(
                        "X-RateLimit-Remaining",
                        "0"
                ));
    }

    private org.springframework.test.web.servlet.ResultActions performLogin(
            String ip,
            String email
    ) throws Exception {
        String body = """
                {
                  "email": "%s",
                  "password": "Password123!"
                }
                """.formatted(email);

        return mockMvc.perform(
                post("/api/v1/auth/login")
                        .header("X-Forwarded-For", ip)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body)
        );
    }

    private org.springframework.test.web.servlet.ResultActions performRegister(
            String ip,
            String email
    ) throws Exception {
        String body = """
                {
                  "name": "Rate Limit User",
                  "email": "%s",
                  "password": "Password123!",
                  "role": "CUSTOMER"
                }
                """.formatted(email);

        return mockMvc.perform(
                post("/api/v1/auth/register")
                        .header("X-Forwarded-For", ip)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body)
        );
    }
}