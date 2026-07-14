package com.programandoenjava.jwt.security;

import com.programandoenjava.jwt.exception.SqlInjectionDetectedException;
import com.programandoenjava.jwt.exception.XssDetectedException;
import com.programandoenjava.jwt.security.port.SqlInjectionValidatorPort;
import com.programandoenjava.jwt.security.port.XssValidatorPort;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
public class InputValidationService implements XssValidatorPort, SqlInjectionValidatorPort {
    private static final List<Pattern> XSS_PATTERNS = List.of(
            pattern("<\\s*/?\\s*script"),
            pattern("javascript\\s*:"),
            pattern("on(error|load|click|mouseover|focus)\\s*="),
            pattern("<\\s*(iframe|object|embed|svg|body|img)\\b"),
            pattern("(eval|expression)\\s*\\("),
            pattern("&#0*60;\\s*script|%3c\\s*script|\\\\x3c\\s*script")
    );

    private static final List<Pattern> SQL_PATTERNS = List.of(
            pattern("(?:'|%27)\\s*(?:or|and)\\s+(?:'[^']*'?|\\d+)\\s*=\\s*(?:'[^']*'?|\\d+)"),
            pattern("(?:--|/\\*|\\*/|#)"),
            pattern("\\bunion\\s+(?:all\\s+)?select\\b"),
            pattern(";\\s*(?:select|insert|update|delete|drop|alter|create|truncate|exec|execute|declare|grant|revoke|shutdown|backup)\\b"),
            pattern("\\b(?:xp_|sp_)\\w+"),
            pattern("\\bwaitfor\\s+delay\\b"),
            pattern("\\bconvert\\s*\\([^)]*select\\b")
    );

    private static final Pattern EMAIL_ALLOWED = Pattern.compile("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");
    private static final Pattern NAME_ALLOWED = Pattern.compile("^[\\p{L}][\\p{L} .'-]{0,119}$");
    private static final Pattern ROLE_ALLOWED = Pattern.compile("(?i)ADMIN|TELLER|CUSTOMER");
    private static final Pattern JWT_ALLOWED = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");

    private final int maxSuspiciousAttempts;
    private final Duration blockDuration;
    private final Map<String, SuspiciousState> suspiciousClients = new ConcurrentHashMap<>();

    public InputValidationService(
            @Value("${application.security.input-protection.suspicious-attempts-before-block:3}") int maxSuspiciousAttempts,
            @Value("${application.security.input-protection.block-minutes:30}") long blockMinutes) {
        this.maxSuspiciousAttempts = maxSuspiciousAttempts;
        this.blockDuration = Duration.ofMinutes(blockMinutes);
    }

    public void validateField(String field, String rawValue) {
        if (rawValue == null) {
            return;
        }
        String value = decode(rawValue);
        if (containsSqlInjection(value)) {
            throw new SqlInjectionDetectedException(field);
        }
        if (containsXss(value)) {
            throw new XssDetectedException(field);
        }

        String normalizedField = field.toLowerCase(Locale.ROOT);
        if (normalizedField.endsWith("email") && !EMAIL_ALLOWED.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid email format");
        }
        if (normalizedField.endsWith("name") && !NAME_ALLOWED.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid name format");
        }
        if (normalizedField.endsWith("role") && !ROLE_ALLOWED.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid role");
        }
        if (normalizedField.contains("token") && value.length() > 20 && !JWT_ALLOWED.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid token format");
        }
        if (normalizedField.endsWith("password")) {
            if (value.contains("<") || value.contains(">")) {
                throw new XssDetectedException(field);
            }
            if (value.contains("'") || value.contains("\"") || value.contains(";")
                    || value.contains("--") || value.contains("/*") || value.contains("*/")) {
                throw new IllegalArgumentException("Password contains unsupported SQL control characters");
            }
        }
    }

    public boolean containsXss(String input) {
        if (input == null) return false;
        String decoded = decode(input);
        return XSS_PATTERNS.stream().anyMatch(pattern -> pattern.matcher(decoded).find());
    }

    public boolean containsSqlInjection(String input) {
        if (input == null) return false;
        String decoded = decode(input);
        return SQL_PATTERNS.stream().anyMatch(pattern -> pattern.matcher(decoded).find());
    }

    public List<String> detectXssPatterns(String input) {
        return detect(input, XSS_PATTERNS);
    }

    public List<String> detectSqlPatterns(String input) {
        return detect(input, SQL_PATTERNS);
    }

    public String sanitizeForLog(String input) {
        if (input == null) return null;
        String clean = input
                .replaceAll("[\\r\\n\\t]", "_")
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;");

        return clean.substring(0, Math.min(clean.length(), 120));
    }

    public void recordSuspiciousAttempt(String ipAddress) {
        Instant now = Instant.now();
        suspiciousClients.compute(ipAddress, (key, state) -> {
            if (state == null || (state.blockedUntil() != null && now.isAfter(state.blockedUntil()))) {
                return new SuspiciousState(1, null);
            }
            int attempts = state.attempts() + 1;
            Instant blockedUntil = attempts >= maxSuspiciousAttempts ? now.plus(blockDuration) : state.blockedUntil();
            return new SuspiciousState(attempts, blockedUntil);
        });
    }

    public boolean isClientBlocked(String ipAddress) {
        SuspiciousState state = suspiciousClients.get(ipAddress);
        if (state == null || state.blockedUntil() == null) return false;
        if (!Instant.now().isBefore(state.blockedUntil())) {
            suspiciousClients.remove(ipAddress);
            return false;
        }
        return true;
    }

    @Scheduled(fixedDelay = 600_000)
    public void cleanExpiredClients() {
        Instant now = Instant.now();
        suspiciousClients.entrySet().removeIf(e ->
                e.getValue().blockedUntil() != null && now.isAfter(e.getValue().blockedUntil()));
    }

    private List<String> detect(String input, List<Pattern> patterns) {
        List<String> result = new ArrayList<>();
        if (input == null) return result;
        String decoded = decode(input);
        patterns.stream().filter(p -> p.matcher(decoded).find()).map(Pattern::pattern).forEach(result::add);
        return result;
    }

    private String decode(String value) {
        String decoded = value;
        for (int i = 0; i < 2; i++) {
            try {
                String next = URLDecoder.decode(decoded, StandardCharsets.UTF_8);
                if (next.equals(decoded)) break;
                decoded = next;
            } catch (IllegalArgumentException ex) {
                break;
            }
        }
        return decoded;
    }

    private static Pattern pattern(String value) {
        return Pattern.compile(value, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);
    }

    private record SuspiciousState(int attempts, Instant blockedUntil) {}
}
