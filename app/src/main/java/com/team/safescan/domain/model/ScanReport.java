package com.team.safescan.domain.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

public final class ScanReport {
    private final String reportId;
    private final String createdAt;
    private final String displayUrl;
    private final String hostname;
    private final String registeredDomain;
    private final OfflineStatus offlineStatus;
    private final OnlineStatus onlineStatus;
    private final List<Finding> findings;
    private final String recommendedAction;
    private final SyncStatus syncStatus;
    private final InputSource inputSource;
    private final String updatedAt;
    private final OnlineAnalysisResult onlineResult;

    public ScanReport(
            String reportId,
            String createdAt,
            String displayUrl,
            String hostname,
            String registeredDomain,
            OfflineStatus offlineStatus,
            OnlineStatus onlineStatus,
            List<Finding> findings,
            String recommendedAction,
            SyncStatus syncStatus,
            InputSource inputSource,
            String updatedAt,
            OnlineAnalysisResult onlineResult) {
        this.reportId = Objects.requireNonNull(reportId, "reportId");
        this.createdAt = createdAt;
        this.displayUrl = displayUrl;
        this.hostname = hostname;
        this.registeredDomain = registeredDomain;
        this.offlineStatus = Objects.requireNonNull(offlineStatus, "offlineStatus");
        this.onlineStatus = Objects.requireNonNull(onlineStatus, "onlineStatus");
        this.findings = Collections.unmodifiableList(new ArrayList<>(Objects.requireNonNull(findings, "findings")));
        this.recommendedAction = recommendedAction;
        this.syncStatus = Objects.requireNonNull(syncStatus, "syncStatus");
        this.inputSource = Objects.requireNonNull(inputSource, "inputSource");
        this.updatedAt = updatedAt;
        this.onlineResult = onlineResult;
    }

    public String getReportId() {
        return reportId;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public String getDisplayUrl() {
        return displayUrl;
    }

    public String getHostname() {
        return hostname;
    }

    public String getRegisteredDomain() {
        return registeredDomain;
    }

    public OfflineStatus getOfflineStatus() {
        return offlineStatus;
    }

    public OnlineStatus getOnlineStatus() {
        return onlineStatus;
    }

    public List<Finding> getFindings() {
        return findings;
    }

    public String getRecommendedAction() {
        return recommendedAction;
    }

    public SyncStatus getSyncStatus() {
        return syncStatus;
    }

    public InputSource getInputSource() {
        return inputSource;
    }

    public String getUpdatedAt() {
        return updatedAt;
    }

    public OnlineAnalysisResult getOnlineResult() {
        return onlineResult;
    }

    // Returns a new snapshot for persistence; preserves report identity.
    public ScanReport withSyncStatus(SyncStatus status, String updatedAt) {
        return new ScanReport(reportId, createdAt, displayUrl, hostname,
                registeredDomain, offlineStatus, onlineStatus, findings,
                recommendedAction, status, inputSource, updatedAt, onlineResult);
    }
}
