package com.programandoenjava.jwt.exception;

public class SqlInjectionDetectedException extends RuntimeException {
    private final String field;

    public SqlInjectionDetectedException(String field) {
        super("SQL Injection attempt detected in field '" + field + "'");
        this.field = field;
    }

    public String getField() { return field; }
}
