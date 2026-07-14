package com.programandoenjava.jwt.auth;

import com.programandoenjava.jwt.auth.dto.AuthRequest;
import com.programandoenjava.jwt.auth.dto.LogoutResponse;
import com.programandoenjava.jwt.auth.dto.RegisterRequest;
import com.programandoenjava.jwt.auth.dto.TokenResponse;
import com.programandoenjava.jwt.exception.InvalidTokenException;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<TokenResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody AuthRequest request) {
        return authService.authenticate(request);
    }

    @PostMapping({"/refresh", "/refresh-token"})
    public TokenResponse refresh(@RequestHeader("Authorization") String authorization) {
        return authService.refresh(extractBearer(authorization));
    }

    @PostMapping("/logout")
    public LogoutResponse logout(@RequestHeader("Authorization") String authorization) {
        authService.logout(extractBearer(authorization));
        SecurityContextHolder.clearContext();
        return LogoutResponse.success();
    }

    private String extractBearer(String header) {
        if (header == null || !header.startsWith("Bearer ") || header.length() <= 7) {
            throw new InvalidTokenException("Authorization header must contain Bearer token");
        }
        return header.substring(7);
    }
}
