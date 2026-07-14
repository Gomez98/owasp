package com.programandoenjava.jwt.auth;

import com.programandoenjava.jwt.auth.dto.AuthRequest;
import com.programandoenjava.jwt.auth.dto.RegisterRequest;
import com.programandoenjava.jwt.auth.dto.TokenResponse;
import com.programandoenjava.jwt.exception.AccountLockedException;
import com.programandoenjava.jwt.exception.InvalidCredentialsException;
import com.programandoenjava.jwt.exception.InvalidTokenException;
import com.programandoenjava.jwt.exception.UserAlreadyExistsException;
import com.programandoenjava.jwt.metrics.MetricsService;
import com.programandoenjava.jwt.security.InputValidationService;
import com.programandoenjava.jwt.security.JwtService;
import com.programandoenjava.jwt.security.LoginAttemptService;
import com.programandoenjava.jwt.token.Token;
import com.programandoenjava.jwt.token.TokenCategory;
import com.programandoenjava.jwt.token.TokenRepository;
import com.programandoenjava.jwt.user.Role;
import com.programandoenjava.jwt.user.User;
import com.programandoenjava.jwt.user.UserRepository;
import io.micrometer.core.instrument.Timer;
import io.micrometer.observation.annotation.Observed;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {
    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final LoginAttemptService loginAttemptService;
    private final InputValidationService validationService;
    private final MetricsService metrics;

    public AuthService(UserRepository userRepository,
                       TokenRepository tokenRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       LoginAttemptService loginAttemptService,
                       InputValidationService validationService,
                       MetricsService metrics) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.loginAttemptService = loginAttemptService;
        this.validationService = validationService;
        this.metrics = metrics;
    }

    @Transactional
    @Observed(name = "auth.register", contextualName = "register-user")
    public TokenResponse register(RegisterRequest request) {
        Timer.Sample sample = metrics.startTimer();
        try {
            if (request.name() == null || request.name().isBlank()
                    || request.email() == null || request.email().isBlank()
                    || request.password() == null || request.password().isBlank()
                    || request.role() == null || request.role().isBlank()) {
                throw new IllegalArgumentException("Name, email, password and role are required");
            }
            validationService.validateField("name", request.name());
            validationService.validateField("email", request.email());
            validationService.validateField("password", request.password());
            validationService.validateField("role", request.role());

            String email = request.email().trim().toLowerCase();
            if (userRepository.existsByEmailIgnoreCase(email)) {
                throw new UserAlreadyExistsException(email);
            }

            User user = userRepository.save(new User(
                    request.name().trim(),
                    email,
                    passwordEncoder.encode(request.password()),
                    Role.from(request.role())));

            TokenResponse response = issueTokenPair(user, false);
            metrics.registrationSucceeded();
            log.info("User registered successfully email={} role={}", email, user.getRole());
            return response;
        } catch (RuntimeException ex) {
            metrics.registrationFailed();
            throw ex;
        } finally {
            metrics.stopRegistrationTimer(sample);
        }
    }

    @Transactional
    @Observed(name = "auth.login", contextualName = "login-user")
    public TokenResponse authenticate(AuthRequest request) {
        Timer.Sample sample = metrics.startTimer();
        String email = request.email() == null ? "" : request.email().trim().toLowerCase();
        try {
            if (email.isBlank() || request.password() == null || request.password().isBlank()) {
                throw new IllegalArgumentException("Email and password are required");
            }
            validationService.validateField("email", email);
            validationService.validateField("password", request.password());

            if (loginAttemptService.isBlocked(email)) {
                throw new AccountLockedException(loginAttemptService.getRemainingMinutes(email));
            }

            User user = userRepository.findByEmailIgnoreCase(email)
                    .orElseThrow(InvalidCredentialsException::new);

            if (!passwordEncoder.matches(request.password(), user.getPassword())) {
                throw new InvalidCredentialsException();
            }

            loginAttemptService.loginSucceeded(email);
            tokenRepository.revokeAllByUserId(user.getId());
            TokenResponse response = issueTokenPair(user, false);
            metrics.loginSucceeded();
            log.info("User authenticated successfully email={} userId={}", email, user.getId());
            return response;
        } catch (InvalidCredentialsException ex) {
            loginAttemptService.loginFailed(email);
            metrics.loginFailed();
            metrics.invalidCredentials();
            log.warn("Authentication failed email={} failedAttempts={}", email,
                    loginAttemptService.getAttempts(email));
            throw ex;
        } finally {
            metrics.stopLoginTimer(sample);
        }
    }

    @Transactional
    @Observed(name = "auth.refresh", contextualName = "refresh-token")
    public TokenResponse refresh(String refreshToken) {
        validationService.validateField("refreshToken", refreshToken);
        Token stored = tokenRepository.findByToken(refreshToken)
                .orElseThrow(() -> new InvalidTokenException("Refresh token not found"));

        if (stored.getCategory() != TokenCategory.REFRESH || !stored.isUsable()
                || !jwtService.isTokenValid(refreshToken)
                || jwtService.extractCategory(refreshToken) != TokenCategory.REFRESH) {
            throw new InvalidTokenException("Refresh token is invalid, expired or revoked");
        }

        Long userId = jwtService.extractUserId(refreshToken);
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new InvalidTokenException("User associated with token was not found"));

        tokenRepository.revokeAllByUserId(userId);
        metrics.refreshUsed();
        return issueTokenPair(user, true);
    }

    @Transactional
    @Observed(name = "auth.logout", contextualName = "logout-user")
    public void logout(String accessToken) {
        validationService.validateField("accessToken", accessToken);
        Token token = tokenRepository.findByToken(accessToken)
                .orElseThrow(() -> new InvalidTokenException("Token not found"));
        if (token.isRevoked()) {
            throw new InvalidTokenException("Token is already revoked");
        }
        token.revokeAndExpire();
        tokenRepository.save(token);
        metrics.jwtRevoked();
        log.info("Token revoked userId={} tokenId={}", token.getUser().getId(), token.getId());
    }

    private TokenResponse issueTokenPair(User user, boolean refreshFlow) {
        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        tokenRepository.save(new Token(accessToken, TokenCategory.ACCESS, user,
                Instant.now().plusMillis(jwtService.getAccessExpirationMs())));
        tokenRepository.save(new Token(refreshToken, TokenCategory.REFRESH, user,
                Instant.now().plusMillis(jwtService.getRefreshExpirationMs())));

        metrics.jwtGenerated();
        metrics.jwtGenerated();
        metrics.refreshGenerated();
        if (refreshFlow) {
            log.info("Token pair renewed userId={}", user.getId());
        }
        return TokenResponse.bearer(accessToken, refreshToken, jwtService.getAccessExpirationSeconds());
    }
}
