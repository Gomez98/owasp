package com.programandoenjava.jwt.security;

import com.programandoenjava.jwt.token.TokenCategory;
import com.programandoenjava.jwt.user.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {
    private final SecretKey signingKey;
    private final long accessExpirationMs;
    private final long refreshExpirationMs;

    public JwtService(
            @Value("${application.security.jwt.secret-key}") String secretKey,
            @Value("${application.security.jwt.expiration}") long accessExpirationMs,
            @Value("${application.security.jwt.refresh-token.expiration}") long refreshExpirationMs) {
        this.signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
        this.accessExpirationMs = accessExpirationMs;
        this.refreshExpirationMs = refreshExpirationMs;
    }

    public String generateAccessToken(User user) {
        return buildToken(user, TokenCategory.ACCESS, accessExpirationMs);
    }

    public String generateRefreshToken(User user) {
        return buildToken(user, TokenCategory.REFRESH, refreshExpirationMs);
    }

    private String buildToken(User user, TokenCategory category, long expirationMs) {
        Instant now = Instant.now();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("user-" + user.getId())
                .claim("userId", user.getId())
                .claim("roles", List.of(user.getRole().name()))
                .claim("scopes", user.getRole().scopes())
                .claim("category", category.name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusMillis(expirationMs)))
                .signWith(signingKey)
                .compact();
    }

    public boolean isTokenValid(String token) {
        try {
            Claims claims = claims(token);
            return claims.getExpiration().after(new Date());
        } catch (JwtException | IllegalArgumentException ex) {
            return false;
        }
    }

    public Long extractUserId(String token) {
        Object userId = claims(token).get("userId");
        if (userId instanceof Number number) {
            return number.longValue();
        }
        String subject = claims(token).getSubject();
        if (subject != null && subject.startsWith("user-")) {
            return Long.parseLong(subject.substring(5));
        }
        throw new JwtException("Invalid token subject");
    }

    public TokenCategory extractCategory(String token) {
        return TokenCategory.valueOf(claims(token).get("category", String.class));
    }

    public Date extractExpiration(String token) {
        return claims(token).getExpiration();
    }

    @SuppressWarnings("unchecked")
    public List<String> extractRoles(String token) {
        Object roles = claims(token).get("roles");
        return roles instanceof List<?> list ? (List<String>) list : Collections.emptyList();
    }

    @SuppressWarnings("unchecked")
    public List<String> extractScopes(String token) {
        Object scopes = claims(token).get("scopes");
        return scopes instanceof List<?> list ? (List<String>) list : Collections.emptyList();
    }

    private Claims claims(String token) {
        return Jwts.parser().verifyWith(signingKey).build()
                .parseSignedClaims(token).getPayload();
    }

    public long getAccessExpirationSeconds() { return accessExpirationMs / 1000; }
    public long getAccessExpirationMs() { return accessExpirationMs; }
    public long getRefreshExpirationMs() { return refreshExpirationMs; }
}
