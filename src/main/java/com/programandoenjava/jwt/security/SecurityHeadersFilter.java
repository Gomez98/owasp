package com.programandoenjava.jwt.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class SecurityHeadersFilter extends OncePerRequestFilter {
    private final boolean enabled;
    private final boolean hstsEnabled;
    private final boolean reportOnly;
    private final String reportUri;

    public SecurityHeadersFilter(
            @Value("${application.security.headers.enabled:true}") boolean enabled,
            @Value("${application.security.headers.hsts-enabled:false}") boolean hstsEnabled,
            @Value("${application.security.headers.csp-report-only:true}") boolean reportOnly,
            @Value("${application.security.headers.csp-report-uri:/api/v1/security/csp-report}") String reportUri) {
        this.enabled = enabled;
        this.hstsEnabled = hstsEnabled;
        this.reportOnly = reportOnly;
        this.reportUri = reportUri;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (enabled) {
            String csp = "default-src 'self'; script-src 'self'; style-src 'self'; "
                    + "img-src 'self' data: https:; font-src 'self'; connect-src 'self'; "
                    + "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
                    + "object-src 'none'; report-uri " + reportUri;
            response.setHeader(reportOnly ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy", csp);
            response.setHeader("X-XSS-Protection", "1; mode=block");
            response.setHeader("X-Content-Type-Options", "nosniff");
            response.setHeader("X-Frame-Options", request.getRequestURI().startsWith("/h2-console") ? "SAMEORIGIN" : "DENY");
            response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
            response.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=(), usb=()");
            response.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
            response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
            response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
            response.setHeader("X-Permitted-Cross-Domain-Policies", "none");
            response.setHeader("X-Download-Options", "noopen");
            if (request.getRequestURI().startsWith("/api/v1/auth")) {
                response.setHeader("Cache-Control", "no-cache, no-store, must-revalidate, private");
                response.setHeader("Pragma", "no-cache");
            }
            if (hstsEnabled && request.isSecure()) {
                response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
            }
        }
        filterChain.doFilter(request, response);
    }
}
