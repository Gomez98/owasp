package com.programandoenjava.jwt.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.programandoenjava.jwt.metrics.MetricsService;
import com.programandoenjava.jwt.token.Token;
import com.programandoenjava.jwt.token.TokenCategory;
import com.programandoenjava.jwt.token.TokenRepository;
import com.programandoenjava.jwt.web.JsonResponseWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

public class JwtAuthenticationFilter extends OncePerRequestFilter {
    private final JwtService jwtService;
    private final TokenRepository tokenRepository;
    private final MetricsService metrics;
    private final ObjectMapper mapper;

    public JwtAuthenticationFilter(JwtService jwtService,
                                   TokenRepository tokenRepository,
                                   MetricsService metrics,
                                   ObjectMapper mapper) {
        this.jwtService = jwtService;
        this.tokenRepository = tokenRepository;
        this.metrics = metrics;
        this.mapper = mapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.equals("/api/v1/auth/register")
                || path.equals("/api/v1/auth/login")
                || path.equals("/api/v1/security/csp-report")
                || path.startsWith("/actuator")
                || path.startsWith("/h2-console")
                || path.equals("/error");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header == null || header.isBlank()) {
            filterChain.doFilter(request, response);
            return;
        }
        if (!header.startsWith("Bearer ")) {
            unauthorized(response, request, "Authorization header must use Bearer scheme");
            return;
        }

        String jwt = header.substring(7);
        long started = System.nanoTime();
        try {
            if (!jwtService.isTokenValid(jwt)) {
                metrics.jwtInvalid();
                unauthorized(response, request, "Token JWT is invalid or expired");
                return;
            }

            Token stored = tokenRepository.findByToken(jwt).orElse(null);
            if (stored == null) {
                metrics.jwtInvalid();
                unauthorized(response, request, "Token is not registered");
                return;
            }
            if (stored.isRevoked()) {
                metrics.jwtRevoked();
                unauthorized(response, request, "Token is revoked");
                return;
            }
            if (stored.isExpired() || stored.getExpiresAt().isBefore(java.time.Instant.now())) {
                metrics.jwtExpired();
                unauthorized(response, request, "Token is expired");
                return;
            }

            TokenCategory category = jwtService.extractCategory(jwt);
            boolean refreshEndpoint = request.getRequestURI().equals("/api/v1/auth/refresh")
                    || request.getRequestURI().equals("/api/v1/auth/refresh-token");
            if ((refreshEndpoint && category != TokenCategory.REFRESH)
                    || (!refreshEndpoint && category != TokenCategory.ACCESS)) {
                metrics.jwtInvalid();
                unauthorized(response, request, "Token category is not valid for this endpoint");
                return;
            }

            Long userId = jwtService.extractUserId(jwt);
            List<SimpleGrantedAuthority> authorities = new ArrayList<>();
            jwtService.extractRoles(jwt).stream()
                    .map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                    .forEach(authorities::add);
            jwtService.extractScopes(jwt).stream()
                    .map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope))
                    .forEach(authorities::add);

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(userId, null, authorities);
            authentication.setDetails("user-" + userId);
            SecurityContextHolder.getContext().setAuthentication(authentication);
            metrics.jwtValidated();
        } catch (RuntimeException ex) {
            metrics.jwtInvalid();
            SecurityContextHolder.clearContext();
            unauthorized(response, request, "Token validation failed");
            return;
        } finally {
            metrics.recordJwtValidation(System.nanoTime() - started);
        }

        // Do not convert downstream controller/service failures into authentication failures.
        filterChain.doFilter(request, response);
    }

    private void unauthorized(HttpServletResponse response, HttpServletRequest request,
                              String message) throws IOException {
        metrics.unauthorized();
        JsonResponseWriter.write(response, mapper, 401, "Unauthorized", message, request.getRequestURI());
    }
}
