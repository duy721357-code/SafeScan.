package com.team.safescan.domain.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

public final class RdapResult {
    private final String status;
    private final String registrar;
    private final String registeredAt;
    private final String updatedAt;
    private final List<String> domainStatuses;

    public RdapResult(
            String status,
            String registrar,
            String registeredAt,
            String updatedAt,
            List<String> domainStatuses) {
        this.status = Objects.requireNonNull(status, "status");
        this.registrar = registrar;
        this.registeredAt = registeredAt;
        this.updatedAt = updatedAt;
        this.domainStatuses = Collections.unmodifiableList(new ArrayList<>(Objects.requireNonNull(domainStatuses, "domainStatuses")));
    }

    public String getStatus() {
        return status;
    }

    public String getRegistrar() {
        return registrar;
    }

    public String getRegisteredAt() {
        return registeredAt;
    }

    public String getUpdatedAt() {
        return updatedAt;
    }

    public List<String> getDomainStatuses() {
        return domainStatuses;
    }
}
