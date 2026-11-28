package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.*;

public interface ThreatCallback {
    void onResult(OnlineAnalysisResult result);
}
