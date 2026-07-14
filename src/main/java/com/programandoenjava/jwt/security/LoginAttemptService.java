package com.programandoenjava.jwt.security;

import com.programandoenjava.jwt.metrics.MetricsService;
import com.programandoenjava.jwt.security.port.LoginAttemptPort;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class LoginAttemptService implements LoginAttemptPort {
    private final int maxAttempts;
    private final Duration lockoutDuration;
    private final MetricsService metrics;
    private final Map<String, AttemptState> states = new ConcurrentHashMap<>();

    public LoginAttemptService(
            @Value("${application.security.brute-force.max-attempts:5}") int maxAttempts,
            @Value("${application.security.brute-force.lockout-minutes:15}") long lockoutMinutes,
            MetricsService metrics) {
        this.maxAttempts = maxAttempts;
        this.lockoutDuration = Duration.ofMinutes(lockoutMinutes);
        this.metrics = metrics;
    }

    public synchronized void loginFailed(String email) {
        String key = normalize(email);
        AttemptState previous = states.get(key);
        if (previous != null && previous.lockedUntil() != null && Instant.now().isBefore(previous.lockedUntil())) {
            return;
        }
        int attempts = previous == null ? 1 : previous.attempts() + 1;
        Instant lockedUntil = attempts >= maxAttempts ? Instant.now().plus(lockoutDuration) : null;
        states.put(key, new AttemptState(attempts, lockedUntil));
        if (attempts == maxAttempts && metrics != null) {
            metrics.accountLocked();
        }
    }

    public void loginSucceeded(String email) {
        states.remove(normalize(email));
    }

    public boolean isBlocked(String email) {
        String key = normalize(email);
        AttemptState state = states.get(key);
        if (state == null || state.lockedUntil() == null) {
            return false;
        }
        if (!Instant.now().isBefore(state.lockedUntil())) {
            states.remove(key);
            return false;
        }
        return true;
    }

    public int getAttempts(String email) {
        AttemptState state = states.get(normalize(email));
        return state == null ? 0 : state.attempts();
    }

    public int getRemainingMinutes(String email) {
        AttemptState state = states.get(normalize(email));
        if (state == null || state.lockedUntil() == null) {
            return 0;
        }
        long seconds = Math.max(0, Duration.between(Instant.now(), state.lockedUntil()).toSeconds());
        return (int) Math.max(1, Math.ceil(seconds / 60.0));
    }

    public void resetAttempts(String email) {
        states.remove(normalize(email));
    }

    private String normalize(String email) {
        return email == null ? "<null>" : email.trim().toLowerCase(Locale.ROOT);
    }

    private record AttemptState(int attempts, Instant lockedUntil) {}
}
