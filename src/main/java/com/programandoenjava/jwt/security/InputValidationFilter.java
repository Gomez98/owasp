package com.programandoenjava.jwt.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.programandoenjava.jwt.exception.SqlInjectionDetectedException;
import com.programandoenjava.jwt.exception.XssDetectedException;
import com.programandoenjava.jwt.metrics.MetricsService;
import com.programandoenjava.jwt.web.CachedBodyHttpServletRequest;
import com.programandoenjava.jwt.web.ClientIpResolver;
import com.programandoenjava.jwt.web.JsonResponseWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class InputValidationFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger(InputValidationFilter.class);
    private final InputValidationService validation;
    private final MetricsService metrics;
    private final ObjectMapper mapper;
    private final boolean enabled;

    public InputValidationFilter(InputValidationService validation,
                                 MetricsService metrics,
                                 ObjectMapper mapper,
                                 @Value("${application.security.input-protection.enabled:true}") boolean enabled) {
        this.validation = validation;
        this.metrics = metrics;
        this.mapper = mapper;
        this.enabled = enabled;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (!enabled || request.getRequestURI().startsWith("/actuator")) {
            filterChain.doFilter(request, response);
            return;
        }

        String ip = ClientIpResolver.resolve(request);
        if (validation.isClientBlocked(ip)) {
            JsonResponseWriter.write(response, mapper, 429, "Too Many Requests",
                    "Too many suspicious requests. IP temporarily blocked.", request.getRequestURI());
            return;
        }

        CachedBodyHttpServletRequest wrapped = shouldCacheBody(request)
                ? new CachedBodyHttpServletRequest(request) : null;
        HttpServletRequest effectiveRequest = wrapped == null ? request : wrapped;

        try {
            validateParameters(request);
            validateAuthorizationHeader(request);
            if (wrapped != null && wrapped.getCachedBody().length > 0) {
                validateJsonBody(wrapped.getCachedBody());
            }
            filterChain.doFilter(effectiveRequest, response);
        } catch (SqlInjectionDetectedException ex) {
            metrics.sqlInjectionDetected();
            validation.recordSuspiciousAttempt(ip);
            log.warn("SQL injection blocked ip={} field={} path={}", ip, ex.getField(), request.getRequestURI());
            JsonResponseWriter.write(response, mapper, 400, "Bad Request",
                    "Invalid input format detected", request.getRequestURI());
        } catch (XssDetectedException ex) {
            metrics.xssDetected();
            validation.recordSuspiciousAttempt(ip);
            log.warn("XSS attempt blocked ip={} field={} path={}", ip, ex.getField(), request.getRequestURI());
            JsonResponseWriter.write(response, mapper, 400, "Bad Request",
                    "Invalid input detected in field '" + ex.getField() + "'", request.getRequestURI());
        } catch (IllegalArgumentException ex) {
            JsonResponseWriter.write(response, mapper, 400, "Bad Request", ex.getMessage(), request.getRequestURI());
        }
    }

    private void validateParameters(HttpServletRequest request) {
        request.getParameterMap().forEach((key, values) -> {
            for (String value : values) validation.validateField(key, value);
        });
    }

    private void validateAuthorizationHeader(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            validation.validateField("authorizationToken", header.substring(7));
        }
    }

    private void validateJsonBody(byte[] bytes) {
        try {
            JsonNode root = mapper.readTree(new String(bytes, StandardCharsets.UTF_8));
            visit("body", root);
        } catch (IOException ignored) {
            // The controller/Jackson will report malformed JSON using the normal 400 flow.
        }
    }

    private void visit(String path, JsonNode node) {
        if (node == null) return;
        if (node.isTextual()) {
            validation.validateField(path, node.textValue());
            return;
        }
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                visit(field.getKey(), field.getValue());
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) visit(path, child);
        }
    }

    private boolean shouldCacheBody(HttpServletRequest request) {
        String contentType = request.getContentType();
        return contentType != null && contentType.toLowerCase().contains("application/json")
                && request.getContentLengthLong() != 0;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();

        return path.startsWith("/h2-console")
                || path.startsWith("/actuator");
    }
}
