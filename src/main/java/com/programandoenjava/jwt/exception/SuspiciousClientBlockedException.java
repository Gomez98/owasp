package com.programandoenjava.jwt.exception;

public class SuspiciousClientBlockedException extends RuntimeException {
    public SuspiciousClientBlockedException() {
        super("Too many suspicious requests. IP temporarily blocked.");
    }
}
