package com.programandoenjava.jwt.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Service;

import java.util.concurrent.TimeUnit;

@Service
public class MetricsService {
    private final MeterRegistry registry;
    private final Counter loginSuccess;
    private final Counter loginFailure;
    private final Counter registrationSuccess;
    private final Counter registrationFailure;
    private final Counter jwtGenerated;
    private final Counter jwtValidated;
    private final Counter jwtExpired;
    private final Counter jwtInvalid;
    private final Counter jwtRevoked;
    private final Counter refreshGenerated;
    private final Counter refreshUsed;
    private final Counter unauthorized;
    private final Counter forbidden;
    private final Counter invalidCredentials;
    private final Counter accountLockout;
    private final Counter rateLimitExceeded;
    private final Counter xssDetected;
    private final Counter sqlInjectionDetected;
    private final Counter cspViolation;
    private final Timer loginDuration;
    private final Timer registrationDuration;
    private final Timer jwtValidationDuration;

    public MetricsService(MeterRegistry registry) {
        this.registry = registry;
        loginSuccess = counter("auth.login.success", "Total successful logins", "authentication");
        loginFailure = counter("auth.login.failure", "Total failed logins", "authentication");
        registrationSuccess = counter("auth.registration.success", "Total successful registrations", "authentication");
        registrationFailure = counter("auth.registration.failure", "Total failed registrations", "authentication");
        jwtGenerated = counter("jwt.token.generated", "Total JWT tokens generated", "jwt");
        jwtValidated = counter("jwt.token.validated", "Total JWT tokens validated", "jwt");
        jwtExpired = counter("jwt.token.expired", "Total expired JWT tokens", "jwt");
        jwtInvalid = counter("jwt.token.invalid", "Total invalid JWT tokens", "jwt");
        jwtRevoked = counter("jwt.token.revoked", "Total revoked JWT tokens", "jwt");
        refreshGenerated = counter("jwt.refresh.token.generated", "Total refresh tokens generated", "jwt");
        refreshUsed = counter("jwt.refresh.token.used", "Total refresh tokens used", "jwt");
        unauthorized = counter("security.access.unauthorized", "Total HTTP 401 responses", "security");
        forbidden = counter("security.access.forbidden", "Total HTTP 403 responses", "security");
        invalidCredentials = counter("security.credentials.invalid", "Total invalid credentials", "security");
        accountLockout = counter("security.account.lockout", "Total account lockouts", "security");
        rateLimitExceeded = counter("security.rate.limit.exceeded", "Total requests rejected by rate limiting", "security");
        xssDetected = counter("security.xss.detected", "Total XSS attempts detected", "security");
        sqlInjectionDetected = counter("security.sql.injection.detected", "Total SQL injection attempts detected", "security");
        cspViolation = counter("security.csp.violation", "Total CSP reports received", "security");
        loginDuration = timer("auth.login.duration", "Login operation duration", "authentication");
        registrationDuration = timer("auth.registration.duration", "Registration operation duration", "authentication");
        jwtValidationDuration = timer("jwt.validation.duration", "JWT validation duration", "jwt");
    }

    private Counter counter(String name, String description, String type) {
        return Counter.builder(name).description(description).tag("type", type).register(registry);
    }

    private Timer timer(String name, String description, String type) {
        return Timer.builder(name).description(description).tag("type", type)
                .publishPercentileHistogram().register(registry);
    }

    public Timer.Sample startTimer() { return Timer.start(registry); }
    public void stopLoginTimer(Timer.Sample sample) { sample.stop(loginDuration); }
    public void stopRegistrationTimer(Timer.Sample sample) { sample.stop(registrationDuration); }
    public void recordJwtValidation(long nanos) { jwtValidationDuration.record(nanos, TimeUnit.NANOSECONDS); }

    public void loginSucceeded() { loginSuccess.increment(); }
    public void loginFailed() { loginFailure.increment(); }
    public void registrationSucceeded() { registrationSuccess.increment(); }
    public void registrationFailed() { registrationFailure.increment(); }
    public void jwtGenerated() { jwtGenerated.increment(); }
    public void jwtValidated() { jwtValidated.increment(); }
    public void jwtExpired() { jwtExpired.increment(); }
    public void jwtInvalid() { jwtInvalid.increment(); }
    public void jwtRevoked() { jwtRevoked.increment(); }
    public void refreshGenerated() { refreshGenerated.increment(); }
    public void refreshUsed() { refreshUsed.increment(); }
    public void unauthorized() { unauthorized.increment(); }
    public void forbidden() { forbidden.increment(); }
    public void invalidCredentials() { invalidCredentials.increment(); }
    public void accountLocked() { accountLockout.increment(); }
    public void rateLimitExceeded() { rateLimitExceeded.increment(); }
    public void xssDetected() { xssDetected.increment(); }
    public void sqlInjectionDetected() { sqlInjectionDetected.increment(); }
    public void cspViolation() { cspViolation.increment(); }
}
