package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.*;

public interface ScanFlowCallback {
    void onOfflineReady(ScanRequest request, OfflineAnalysisResult result);
    void onReportReady(String reportId);
    void onError(String requestId, String messageVi);
}
