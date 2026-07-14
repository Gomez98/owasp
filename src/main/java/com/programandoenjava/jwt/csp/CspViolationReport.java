package com.programandoenjava.jwt.csp;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record CspViolationReport(@JsonProperty("csp-report") @NotNull @Valid Violation violation) {
    public record Violation(
            @JsonProperty("document-uri") @NotBlank String documentUri,
            @JsonProperty("violated-directive") @NotBlank String violatedDirective,
            @JsonProperty("blocked-uri") String blockedUri,
            @JsonProperty("source-file") String sourceFile,
            @JsonProperty("line-number") Integer lineNumber,
            @JsonProperty("column-number") Integer columnNumber) {
    }
}
