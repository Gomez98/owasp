package com.programandoenjava.jwt.security.port;

import com.programandoenjava.jwt.security.RateLimitService.RateLimitDecision;

public interface RateLimitPort {
    RateLimitDecision consume(String key, int limit, long windowSeconds);
    void reset(String key);
}
