package com.programandoenjava.jwt.integration;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.programandoenjava.jwt.security.LoginAttemptService;
import com.programandoenjava.jwt.token.TokenRepository;
import com.programandoenjava.jwt.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class BruteForceProtectionIntegrationTest {
    private static final String EMAIL = "lockout@example.com";

    @Autowired MockMvc mockMvc;
    @Autowired TokenRepository tokenRepository;
    @Autowired UserRepository userRepository;
    @Autowired LoginAttemptService loginAttemptService;

    @BeforeEach
    void setUp() throws Exception {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
        loginAttemptService.resetAttempts(EMAIL);
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Lockout User","email":"lockout@example.com",\
                                "password":"Password123!","role":"CUSTOMER"}
                                """))
                .andExpect(status().isCreated());
    }

    @Test
    void locksTheAccountAfterFiveFailedLogins() throws Exception {
        for (int attempt = 1; attempt <= 5; attempt++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email":"lockout@example.com","password":"WrongPassword1!"}
                                    """))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"lockout@example.com","password":"Password123!"}
                                """))
                .andExpect(status().isTooManyRequests());
    }
}
