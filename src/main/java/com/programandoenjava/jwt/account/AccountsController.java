package com.programandoenjava.jwt.account;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/accounts")
public class AccountsController {
    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_accounts:read')")
    public Map<String, Object> list(Authentication authentication) {
        return Map.of(
                "accounts", List.of(
                        new Account(1L, "Checking Account", 5000.00),
                        new Account(2L, "Savings Account", 15000.00)),
                "userId", authentication.getPrincipal(),
                "requiredScope", "accounts:read");
    }

    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_accounts:write')")
    public ResponseEntity<Map<String, Object>> create(@RequestBody CreateAccountRequest request,
                                                       Authentication authentication) {
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "id", 3L,
                "name", request.name(),
                "balance", request.initialBalance(),
                "userId", authentication.getPrincipal(),
                "requiredScope", "accounts:write"));
    }

    @PostMapping("/{id}/transfer")
    @PreAuthorize("hasAuthority('SCOPE_transfers:create')")
    public Map<String, Object> transfer(@PathVariable Long id,
                                        @RequestBody TransferRequest request,
                                        Authentication authentication) {
        return Map.of(
                "transferId", "TRF-" + Instant.now().toEpochMilli(),
                "fromAccount", id,
                "toAccount", request.toAccountId(),
                "amount", request.amount(),
                "userId", authentication.getPrincipal(),
                "requiredScope", "transfers:create");
    }

    @PostMapping("/{id}/beneficiaries")
    @PreAuthorize("hasAuthority('SCOPE_beneficiaries:manage')")
    public ResponseEntity<Map<String, Object>> addBeneficiary(@PathVariable Long id,
                                                               @RequestBody AddBeneficiaryRequest request,
                                                               Authentication authentication) {
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "beneficiaryId", "BEN-" + Instant.now().toEpochMilli(),
                "accountId", id,
                "beneficiaryName", request.beneficiaryName(),
                "beneficiaryEmail", request.beneficiaryEmail(),
                "userId", authentication.getPrincipal(),
                "requiredScope", "beneficiaries:manage"));
    }

    public record Account(Long id, String name, Double balance) {}
    public record CreateAccountRequest(String name, Double initialBalance) {}
    public record TransferRequest(Long toAccountId, Double amount) {}
    public record AddBeneficiaryRequest(String beneficiaryName, String beneficiaryEmail) {}
}
