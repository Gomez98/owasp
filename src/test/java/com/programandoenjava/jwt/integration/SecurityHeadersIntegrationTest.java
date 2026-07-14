package com.programandoenjava.jwt.integration;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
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
        "application.security.headers.enabled=true",
        "application.security.headers.hsts-enabled=true",
        "application.security.headers.csp-report-only=false",
        "application.security.headers.csp-report-uri=/api/v1/security/csp-report"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Security headers integration tests")
class SecurityHeadersIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    @DisplayName("Debe aplicar todos los headers en una petición HTTPS")
    void appliesAllSecurityHeadersOnHttpsRequests() throws Exception {
        mockMvc.perform(
                        get("/actuator/health").secure(true)
                )
                .andExpect(status().isOk())

                .andExpect(header().string(
                        "X-Frame-Options",
                        "DENY"
                ))
                .andExpect(header().string(
                        "X-Content-Type-Options",
                        "nosniff"
                ))
                .andExpect(header().string(
                        "X-XSS-Protection",
                        "1; mode=block"
                ))
                .andExpect(header().string(
                        "Referrer-Policy",
                        "strict-origin-when-cross-origin"
                ))

                .andExpect(header().string(
                        "Strict-Transport-Security",
                        containsString("max-age=31536000")
                ))
                .andExpect(header().string(
                        "Strict-Transport-Security",
                        containsString("includeSubDomains")
                ))

                .andExpect(header().exists(
                        "Content-Security-Policy"
                ))
                .andExpect(header().string(
                        "Content-Security-Policy",
                        containsString("default-src 'self'")
                ))
                .andExpect(header().string(
                        "Content-Security-Policy",
                        containsString("script-src 'self'")
                ))
                .andExpect(header().string(
                        "Content-Security-Policy",
                        containsString("frame-ancestors 'none'")
                ))
                .andExpect(header().string(
                        "Content-Security-Policy",
                        containsString(
                                "report-uri /api/v1/security/csp-report"
                        )
                ))
                .andExpect(header().doesNotExist(
                        "Content-Security-Policy-Report-Only"
                ))

                .andExpect(header().string(
                        "Permissions-Policy",
                        containsString("geolocation=()")
                ))
                .andExpect(header().string(
                        "Permissions-Policy",
                        containsString("microphone=()")
                ))
                .andExpect(header().string(
                        "Permissions-Policy",
                        containsString("camera=()")
                ))

                .andExpect(header().string(
                        "Cross-Origin-Embedder-Policy",
                        "require-corp"
                ))
                .andExpect(header().string(
                        "Cross-Origin-Opener-Policy",
                        "same-origin"
                ))
                .andExpect(header().string(
                        "Cross-Origin-Resource-Policy",
                        "same-origin"
                ))
                .andExpect(header().string(
                        "X-Permitted-Cross-Domain-Policies",
                        "none"
                ))
                .andExpect(header().string(
                        "X-Download-Options",
                        "noopen"
                ));
    }

    @Test
    @DisplayName("Debe aplicar headers incluso en respuestas de error")
    void appliesHeadersToErrorResponses() throws Exception {
        mockMvc.perform(
                        post("/api/v1/auth/login")
                                .secure(true)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                {
                                  "email": "missing@example.com",
                                  "password": "Password123!"
                                }
                                """)
                )
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        "X-Frame-Options",
                        "DENY"
                ))
                .andExpect(header().exists(
                        "Content-Security-Policy"
                ))
                .andExpect(header().string(
                        "Strict-Transport-Security",
                        containsString("max-age=31536000")
                ))
                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));
    }
}