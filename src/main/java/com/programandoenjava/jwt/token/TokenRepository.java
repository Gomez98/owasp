package com.programandoenjava.jwt.token;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface TokenRepository extends JpaRepository<Token, Long> {
    Optional<Token> findByToken(String token);

    List<Token> findAllByUserIdAndRevokedFalseAndExpiredFalse(Long userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
        update Token t
           set t.revoked = true,
               t.expired = true
         where t.user.id = :userId
           and (t.revoked = false or t.expired = false)
        """)
    int revokeAllByUserId(@Param("userId") Long userId);
}
