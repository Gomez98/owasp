package com.programandoenjava.jwt.integration;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
        "application.security.input-protection.enabled=true",
        "application.security.input-protection.suspicious-attempts-before-block=3",
        "application.security.input-protection.block-minutes=30"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Input protection integration tests")
class InputProtectionIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    @DisplayName("Debe rechazar XSS en el nombre")
    void rejectsXssInRegisterName() throws Exception {
        mockMvc.perform(
                        post("/api/v1/auth/register")
                                .header(
                                        "X-Forwarded-For",
                                        "203.0.113.10"
                                )
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                {
                                  "name": "<script>alert('XSS')</script>",
                                  "email": "xss@example.com",
                                  "password": "Password123!",
                                  "role": "CUSTOMER"
                                }
                                """)
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath(
                        "$.message",
                        containsString("name")
                ));
    }

    @Test
    @DisplayName("Debe rechazar SQL Injection en login")
    void rejectsSqlInjectionInLogin() throws Exception {
        mockMvc.perform(
                        post("/api/v1/auth/login")
                                .header(
                                        "X-Forwarded-For",
                                        "203.0.113.20"
                                )
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                {
                                  "email": "admin'--",
                                  "password": "Password123!"
                                }
                                """)
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.message").value(
                        "Invalid input format detected"
                ));
    }

    @Test
    @DisplayName("Debe bloquear la IP después de tres intentos sospechosos")
    void blocksIpAfterThreeSuspiciousRequests() throws Exception {
        String ip = "203.0.113.30";

        for (int attempt = 1; attempt <= 3; attempt++) {
            mockMvc.perform(
                    post("/api/v1/auth/login")
                            .header("X-Forwarded-For", ip)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "email": "admin'--",
                                      "password": "Password123!"
                                    }
                                    """)
            ).andExpect(status().isBadRequest());
        }

        mockMvc.perform(
                        post("/api/v1/auth/login")
                                .header("X-Forwarded-For", ip)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                {
                                  "email": "valid@example.com",
                                  "password": "Password123!"
                                }
                                """)
                )
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.status").value(429))
                .andExpect(jsonPath(
                        "$.message",
                        containsString("suspicious requests")
                ));
    }
}