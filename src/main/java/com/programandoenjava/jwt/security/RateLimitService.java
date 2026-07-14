package com.programandoenjava.jwt.security;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import com.programandoenjava.jwt.security.port.RateLimitPort;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
public class RateLimitService implements RateLimitPort {
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    public RateLimitDecision consume(String key, int limit, long windowSeconds) {
        long now = Instant.now().getEpochSecond();
        Window updated = windows.compute(key, (ignored, current) -> {
            if (current == null || now >= current.resetEpoch()) {
                return new Window(1, now + windowSeconds);
            }
            return new Window(current.count() + 1, current.resetEpoch());
        });
        int remaining = Math.max(0, limit - updated.count());
        return new RateLimitDecision(updated.count() <= limit, limit, remaining, updated.resetEpoch());
    }

    public void reset(String key) {
        windows.remove(key);
    }

    @Scheduled(fixedDelay = 300_000)
    public void cleanExpiredWindows() {
        long now = Instant.now().getEpochSecond();
        windows.entrySet().removeIf(entry -> now >= entry.getValue().resetEpoch());
    }

    private record Window(int count, long resetEpoch) {}

    public record RateLimitDecision(boolean allowed, int limit, int remaining, long resetEpoch) {}
}
