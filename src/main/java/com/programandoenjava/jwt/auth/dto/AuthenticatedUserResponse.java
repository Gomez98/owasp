package com.programandoenjava.jwt.auth.dto;

import java.util.List;

public record AuthenticatedUserResponse(
        boolean authenticated,
        Object userId,
        Object details,
        List<String> authorities) {
}
