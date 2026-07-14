package com.programandoenjava.jwt.auth.dto;

import java.time.Instant;

public record LogoutResponse(String message, Instant timestamp) {
    public static LogoutResponse success() {
        return new LogoutResponse("Logout successful", Instant.now());
    }
}
