package com.programandoenjava.jwt.observability;

import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class TraceIdFilter extends OncePerRequestFilter {
    private final ObjectProvider<Tracer> tracerProvider;

    public TraceIdFilter(ObjectProvider<Tracer> tracerProvider) {
        this.tracerProvider = tracerProvider;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (request.getRequestURI().startsWith("/actuator")) {
            filterChain.doFilter(request, response);
            return;
        }

        Tracer tracer = tracerProvider.getIfAvailable();
        Span span = tracer == null ? null : tracer.currentSpan();
        String traceId = span == null ? UUID.randomUUID().toString().replace("-", "") : span.context().traceId();
        String spanId = span == null ? "" : span.context().spanId();
        String requestId = request.getHeader("X-Request-Id");
        if (requestId == null || requestId.isBlank()) requestId = UUID.randomUUID().toString();

        MDC.put("traceId", traceId);
        MDC.put("spanId", spanId);
        MDC.put("requestId", requestId);
        response.setHeader("X-Trace-Id", traceId);
        if (!spanId.isBlank()) response.setHeader("X-Span-Id", spanId);
        response.setHeader("X-Request-Id", requestId);

        if (span != null) {
            span.tag("http.method", request.getMethod());
            span.tag("http.path", request.getRequestURI());
        }
        try {
            filterChain.doFilter(request, response);
            if (span != null) span.tag("http.status_code", String.valueOf(response.getStatus()));
        } finally {
            MDC.clear();
        }
    }
}
