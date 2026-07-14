package com.programandoenjava.jwt.exception;

public class AccountLockedException extends RuntimeException {
    private final int remainingMinutes;

    public AccountLockedException(int remainingMinutes) {
        super("Account temporarily locked due to multiple failed login attempts. Try again in "
                + remainingMinutes + " minutes.");
        this.remainingMinutes = remainingMinutes;
    }

    public int getRemainingMinutes() {
        return remainingMinutes;
    }
}
