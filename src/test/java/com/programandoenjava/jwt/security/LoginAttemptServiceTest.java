package com.programandoenjava.jwt.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class LoginAttemptServiceTest {
    private LoginAttemptService service;

    @BeforeEach
    void setUp() {
        service = new LoginAttemptService(5, 15, null);
    }

    @Test
    void doesNotBlockBeforeMaximumAttempts() {
        for (int i = 0; i < 4; i++) service.loginFailed("user@example.com");
        assertThat(service.getAttempts("user@example.com")).isEqualTo(4);
        assertThat(service.isBlocked("user@example.com")).isFalse();
    }

    @Test
    void blocksAtMaximumAttempts() {
        for (int i = 0; i < 5; i++) service.loginFailed("blocked@example.com");
        assertThat(service.isBlocked("blocked@example.com")).isTrue();
        assertThat(service.getRemainingMinutes("blocked@example.com")).isBetween(1, 15);
    }

    @Test
    void successfulLoginResetsAttempts() {
        service.loginFailed("reset@example.com");
        service.loginFailed("reset@example.com");
        service.loginSucceeded("reset@example.com");
        assertThat(service.getAttempts("reset@example.com")).isZero();
        assertThat(service.isBlocked("reset@example.com")).isFalse();
    }

    @Test
    void tracksUsersIndependently() {
        for (int i = 0; i < 5; i++) service.loginFailed("one@example.com");
        service.loginFailed("two@example.com");
        assertThat(service.isBlocked("one@example.com")).isTrue();
        assertThat(service.isBlocked("two@example.com")).isFalse();
    }
}
