package com.programandoenjava.jwt.user;

import java.util.List;

public enum Role {
    ADMIN(List.of(Permission.ACCOUNTS_READ, Permission.ACCOUNTS_WRITE,
            Permission.TRANSFERS_CREATE, Permission.BENEFICIARIES_MANAGE)),
    TELLER(List.of(Permission.ACCOUNTS_READ, Permission.ACCOUNTS_WRITE,
            Permission.TRANSFERS_CREATE)),
    CUSTOMER(List.of(Permission.ACCOUNTS_READ));

    private final List<Permission> permissions;

    Role(List<Permission> permissions) {
        this.permissions = List.copyOf(permissions);
    }

    public List<Permission> getPermissions() {
        return permissions;
    }

    public List<String> scopes() {
        return permissions.stream().map(Permission::getScope).toList();
    }

    public static Role from(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Role is required");
        }
        try {
            return Role.valueOf(value.trim().toUpperCase());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid role: " + value);
        }
    }
}
