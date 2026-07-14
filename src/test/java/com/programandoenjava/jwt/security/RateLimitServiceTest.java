package com.programandoenjava.jwt.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("RateLimitService tests")
class RateLimitServiceTest {

    private RateLimitService service;

    @BeforeEach
    void setUp() {
        service = new RateLimitService();
    }

    @Test
    @DisplayName("Debe permitir cinco solicitudes y bloquear la sexta")
    void allowsFiveRequestsAndBlocksTheSixth() {
        String key = "login:192.0.2.10";
        int limit = 5;

        for (int request = 1; request <= limit; request++) {
            RateLimitService.RateLimitDecision decision =
                    service.consume(key, limit, 60);

            assertThat(decision.allowed()).isTrue();
            assertThat(decision.limit()).isEqualTo(limit);
            assertThat(decision.remaining())
                    .isEqualTo(limit - request);
            assertThat(decision.resetEpoch())
                    .isGreaterThanOrEqualTo(
                            Instant.now().getEpochSecond()
                    );
        }

        RateLimitService.RateLimitDecision rejected =
                service.consume(key, limit, 60);

        assertThat(rejected.allowed()).isFalse();
        assertThat(rejected.limit()).isEqualTo(limit);
        assertThat(rejected.remaining()).isZero();
    }

    @Test
    @DisplayName("Debe mantener ventanas independientes por IP")
    void tracksDifferentIpsIndependently() {
        String firstIp = "login:192.0.2.20";
        String secondIp = "login:192.0.2.21";

        for (int request = 0; request < 5; request++) {
            service.consume(firstIp, 5, 60);
        }

        RateLimitService.RateLimitDecision firstIpRejected =
                service.consume(firstIp, 5, 60);

        RateLimitService.RateLimitDecision secondIpAllowed =
                service.consume(secondIp, 5, 60);

        assertThat(firstIpRejected.allowed()).isFalse();

        assertThat(secondIpAllowed.allowed()).isTrue();
        assertThat(secondIpAllowed.remaining()).isEqualTo(4);
    }

    @Test
    @DisplayName("Debe permitir solicitudes después de resetear la ventana")
    void allowsRequestsAfterManualReset() {
        String key = "login:192.0.2.30";

        for (int request = 0; request < 5; request++) {
            service.consume(key, 5, 60);
        }

        assertThat(service.consume(key, 5, 60).allowed())
                .isFalse();

        service.reset(key);

        RateLimitService.RateLimitDecision afterReset =
                service.consume(key, 5, 60);

        assertThat(afterReset.allowed()).isTrue();
        assertThat(afterReset.remaining()).isEqualTo(4);
    }

    @Test
    @DisplayName("Debe iniciar una nueva ventana al expirar la anterior")
    void startsNewWindowAfterExpiration() {
        String key = "login:192.0.2.40";

        RateLimitService.RateLimitDecision first =
                service.consume(key, 1, 0);

        RateLimitService.RateLimitDecision second =
                service.consume(key, 1, 0);

        assertThat(first.allowed()).isTrue();
        assertThat(second.allowed()).isTrue();
    }
}