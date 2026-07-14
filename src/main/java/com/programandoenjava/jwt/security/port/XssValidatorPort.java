package com.programandoenjava.jwt.security.port;

import java.util.List;

public interface XssValidatorPort {
    boolean containsXss(String input);
    List<String> detectXssPatterns(String input);
}
