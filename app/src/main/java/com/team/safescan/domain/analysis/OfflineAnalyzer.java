package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.*;

public interface OfflineAnalyzer {
    OfflineAnalysisResult analyze(ScanRequest request);
}
