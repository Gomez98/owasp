package com.programandoenjava.jwt.user;

public record UserId(long value) {
    public UserId {
        if (value <= 0) {
            throw new IllegalArgumentException("User ID must be a positive number");
        }
    }

    public static UserId of(String raw) {
        if (raw == null || !raw.matches("[1-9][0-9]*")) {
            throw new IllegalArgumentException("User ID must contain only positive digits");
        }
        return new UserId(Long.parseLong(raw));
    }
}
