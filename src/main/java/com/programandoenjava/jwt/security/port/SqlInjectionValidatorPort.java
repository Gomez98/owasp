package com.programandoenjava.jwt.security.port;

import java.util.List;

public interface SqlInjectionValidatorPort {
    boolean containsSqlInjection(String input);
    List<String> detectSqlPatterns(String input);
}
