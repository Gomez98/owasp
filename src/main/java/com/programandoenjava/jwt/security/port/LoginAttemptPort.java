package com.programandoenjava.jwt.security.port;

public interface LoginAttemptPort {
    void loginFailed(String email);
    void loginSucceeded(String email);
    boolean isBlocked(String email);
    int getAttempts(String email);
    int getRemainingMinutes(String email);
    void resetAttempts(String email);
}
