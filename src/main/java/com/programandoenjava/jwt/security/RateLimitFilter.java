package com.programandoenjava.jwt.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.programandoenjava.jwt.metrics.MetricsService;
import com.programandoenjava.jwt.web.ClientIpResolver;
import com.programandoenjava.jwt.web.JsonResponseWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 30)
public class RateLimitFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);
    private final RateLimitService service;
    private final MetricsService metrics;
    private final ObjectMapper mapper;
    private final boolean enabled;
    private final int loginLimit;
    private final long loginWindowSeconds;
    private final int registerLimit;
    private final long registerWindowSeconds;

    public RateLimitFilter(RateLimitService service,
                           MetricsService metrics,
                           ObjectMapper mapper,
                           @Value("${application.security.rate-limit.enabled:true}") boolean enabled,
                           @Value("${application.security.rate-limit.login.max-requests:20}") int loginLimit,
                           @Value("${application.security.rate-limit.login.window-seconds:60}") long loginWindowSeconds,
                           @Value("${application.security.rate-limit.register.max-requests:5}") int registerLimit,
                           @Value("${application.security.rate-limit.register.window-seconds:3600}") long registerWindowSeconds) {
        this.service = service;
        this.metrics = metrics;
        this.mapper = mapper;
        this.enabled = enabled;
        this.loginLimit = loginLimit;
        this.loginWindowSeconds = loginWindowSeconds;
        this.registerLimit = registerLimit;
        this.registerWindowSeconds = registerWindowSeconds;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        Rule rule = ruleFor(request);
        if (!enabled || rule == null) {
            filterChain.doFilter(request, response);
            return;
        }

        String ip = ClientIpResolver.resolve(request);
        RateLimitService.RateLimitDecision decision = service.consume(
                rule.name() + ':' + ip, rule.limit(), rule.windowSeconds());

        response.setHeader("X-RateLimit-Limit", String.valueOf(decision.limit()));
        response.setHeader("X-RateLimit-Remaining", String.valueOf(decision.remaining()));
        response.setHeader("X-RateLimit-Reset", String.valueOf(decision.resetEpoch()));

        if (!decision.allowed()) {
            metrics.rateLimitExceeded();
            log.warn("Rate limit exceeded ip={} endpoint={}", ip, request.getRequestURI());
            JsonResponseWriter.write(response, mapper, 429, "Too Many Requests",
                    "Rate limit exceeded. Try again after the reset time.", request.getRequestURI());
            return;
        }
        filterChain.doFilter(request, response);
    }

    private Rule ruleFor(HttpServletRequest request) {
        if (!"POST".equalsIgnoreCase(request.getMethod())) return null;
        return switch (request.getRequestURI()) {
            case "/api/v1/auth/login" -> new Rule("login", loginLimit, loginWindowSeconds);
            case "/api/v1/auth/register" -> new Rule("register", registerLimit, registerWindowSeconds);
            default -> null;
        };
    }

    private record Rule(String name, int limit, long windowSeconds) {}
}
