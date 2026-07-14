package com.programandoenjava.jwt.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RateLimitServiceTest {
    private RateLimitService service;

    @BeforeEach
    void setUp() {
        service = new RateLimitService();
    }

    @Test
    void allowsRequestsWithinLimitAndBlocksNextOne() {
        String key = "login:192.168.1.10";
        assertThat(service.consume(key, 3, 60).allowed()).isTrue();
        assertThat(service.consume(key, 3, 60).allowed()).isTrue();
        var third = service.consume(key, 3, 60);
        assertThat(third.allowed()).isTrue();
        assertThat(third.remaining()).isZero();
        assertThat(service.consume(key, 3, 60).allowed()).isFalse();
    }

    @Test
    void tracksDifferentClientsIndependently() {
        service.consume("login:ip-a", 1, 60);
        assertThat(service.consume("login:ip-a", 1, 60).allowed()).isFalse();
        assertThat(service.consume("login:ip-b", 1, 60).allowed()).isTrue();
    }

    @Test
    void resetAllowsRequestsAgain() {
        String key = "register:ip-c";
        service.consume(key, 1, 3600);
        assertThat(service.consume(key, 1, 3600).allowed()).isFalse();
        service.reset(key);
        assertThat(service.consume(key, 1, 3600).allowed()).isTrue();
    }
}
