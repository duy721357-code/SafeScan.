package com.team.safescan.domain.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

public final class OnlineAnalysisResult {
    private final String requestId;
    private final OnlineStatus status;
    private final String provider;
    private final List<String> threatTypes;
    private final String checkedAt;
    private final String errorCode;
    private final RdapResult rdapResult;

    public OnlineAnalysisResult(
            String requestId,
            OnlineStatus status,
            String provider,
            List<String> threatTypes,
            String checkedAt,
            String errorCode,
            RdapResult rdapResult) {
        this.requestId = Objects.requireNonNull(requestId, "requestId");
        this.status = Objects.requireNonNull(status, "status");
        this.provider = provider;
        this.threatTypes = Collections.unmodifiableList(new ArrayList<>(Objects.requireNonNull(threatTypes, "threatTypes")));
        this.checkedAt = checkedAt;
        this.errorCode = errorCode;
        this.rdapResult = rdapResult;
    }

    public String getRequestId() {
        return requestId;
    }

    public OnlineStatus getStatus() {
        return status;
    }

    public String getProvider() {
        return provider;
    }

    public List<String> getThreatTypes() {
        return threatTypes;
    }

    public String getCheckedAt() {
        return checkedAt;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public RdapResult getRdapResult() {
        return rdapResult;
    }

    // Used by the coordinator when the user skips online checking.
    public static OnlineAnalysisResult notRequested(String requestId) {
        return new OnlineAnalysisResult(requestId, OnlineStatus.NOT_REQUESTED,
                null, Collections.emptyList(), null, null, null);
    }
}
