package com.programandoenjava.jwt.user;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class UserIdTest {
    @Test
    void acceptsPositiveNumbers() {
        assertThat(UserId.of("123").value()).isEqualTo(123L);
    }

    @Test
    void rejectsZeroNegativeAndNonNumericValues() {
        assertThatThrownBy(() -> UserId.of("0")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UserId.of("-1")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> UserId.of("1 OR 1=1")).isInstanceOf(IllegalArgumentException.class);
    }
}
