package com.programandoenjava.jwt.auth;

import com.programandoenjava.jwt.auth.dto.AuthenticatedUserResponse;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/protected")
public class ProtectedController {
    @GetMapping("/me")
    public AuthenticatedUserResponse me(Authentication authentication) {
        List<String> authorities = authentication.getAuthorities().stream()
                .map(Object::toString).toList();
        return new AuthenticatedUserResponse(true, authentication.getPrincipal(),
                authentication.getDetails(), authorities);
    }
}
