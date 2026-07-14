package com.programandoenjava.jwt.exception;

public class XssDetectedException extends RuntimeException {
    private final String field;

    public XssDetectedException(String field) {
        super("Potentially malicious XSS content detected in field '" + field + "'");
        this.field = field;
    }

    public String getField() { return field; }
}
