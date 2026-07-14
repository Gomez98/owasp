package com.programandoenjava.jwt.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AuthRequest(
        @NotBlank(message = "Email is required")
        @Email(message = "Invalid email format")
        @Size(max = 180)
        String email,

        @NotBlank(message = "Password is required")
        @Size(max = 72)
        String password) {
}
