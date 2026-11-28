package com.team.safescan.domain.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class ScanRequest {
    private final String requestId;
    private final InputSource inputSource;
    private final String rawInput;
    private final String submittedAt;
    private final boolean onlineConsent;

    public ScanRequest(
            String requestId,
            InputSource inputSource,
            String rawInput,
            String submittedAt,
            boolean onlineConsent) {
        this.requestId = Objects.requireNonNull(requestId, "requestId");
        this.inputSource = Objects.requireNonNull(inputSource, "inputSource");
        this.rawInput = Objects.requireNonNull(rawInput, "rawInput");
        this.submittedAt = Objects.requireNonNull(submittedAt, "submittedAt");
        this.onlineConsent = onlineConsent;
    }

    public String getRequestId() {
        return requestId;
    }

    public InputSource getInputSource() {
        return inputSource;
    }

    public String getRawInput() {
        return rawInput;
    }

    public String getSubmittedAt() {
        return submittedAt;
    }

    public boolean isOnlineConsent() {
        return onlineConsent;
    }

    // A new scan has no online consent by default.
    public ScanRequest(String rawInput, InputSource inputSource) {
        this(UUID.randomUUID().toString(), inputSource, rawInput,
                Instant.now().toString(), false);
    }

    // Consent changes do not create another scan request.
    public ScanRequest withOnlineConsent(boolean consent) {
        return new ScanRequest(requestId, inputSource, rawInput, submittedAt, consent);
    }
}
