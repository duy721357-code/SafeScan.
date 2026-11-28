package com.team.safescan.domain.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

public final class OfflineAnalysisResult {
    private final String requestId;
    private final String hostname;
    private final String asciiHostname;
    private final String registeredDomain;
    private final List<Finding> findings;
    private final String engineVersion;
    private final OfflineStatus offlineStatus;

    public OfflineAnalysisResult(
            String requestId,
            String hostname,
            String asciiHostname,
            String registeredDomain,
            List<Finding> findings,
            String engineVersion,
            OfflineStatus offlineStatus) {
        this.requestId = Objects.requireNonNull(requestId, "requestId");
        this.hostname = hostname;
        this.asciiHostname = asciiHostname;
        this.registeredDomain = registeredDomain;
        this.findings = Collections.unmodifiableList(new ArrayList<>(Objects.requireNonNull(findings, "findings")));
        this.engineVersion = engineVersion;
        this.offlineStatus = Objects.requireNonNull(offlineStatus, "offlineStatus");
    }

    public String getRequestId() {
        return requestId;
    }

    public String getHostname() {
        return hostname;
    }

    public String getAsciiHostname() {
        return asciiHostname;
    }

    public String getRegisteredDomain() {
        return registeredDomain;
    }

    public List<Finding> getFindings() {
        return findings;
    }

    public String getEngineVersion() {
        return engineVersion;
    }

    public OfflineStatus getOfflineStatus() {
        return offlineStatus;
    }
}
