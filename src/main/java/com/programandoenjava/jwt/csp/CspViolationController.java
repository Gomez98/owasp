package com.programandoenjava.jwt.csp;

import com.programandoenjava.jwt.metrics.MetricsService;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/security")
public class CspViolationController {
    private static final Logger log = LoggerFactory.getLogger(CspViolationController.class);
    private final MetricsService metrics;

    public CspViolationController(MetricsService metrics) {
        this.metrics = metrics;
    }

    @PostMapping(value = "/csp-report", consumes = {"application/csp-report", "application/json"})
    public ResponseEntity<Void> record(@Valid @RequestBody CspViolationReport report) {
        metrics.cspViolation();
        if (report != null && report.violation() != null) {
            log.warn("CSP violation directive={} blockedUri={} documentUri={}",
                    report.violation().violatedDirective(),
                    report.violation().blockedUri(),
                    report.violation().documentUri());
        }
        return ResponseEntity.noContent().build();
    }
}
