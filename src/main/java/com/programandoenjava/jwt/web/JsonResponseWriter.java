package com.programandoenjava.jwt.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.programandoenjava.jwt.exception.ApiError;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class JsonResponseWriter {
    private JsonResponseWriter() {
    }

    public static void write(HttpServletResponse response, ObjectMapper mapper,
                             int status, String error, String message, String path) throws IOException {
        response.setStatus(status);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType("application/json");
        mapper.writeValue(response.getWriter(), ApiError.of(status, error, message, path));
    }
}
