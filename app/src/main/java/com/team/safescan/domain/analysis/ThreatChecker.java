package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.*;

public interface ThreatChecker {
    // Implementations must respect consent and return exactly one terminal result.
    void check(ScanRequest request, String registeredDomain, ThreatCallback callback);
}
