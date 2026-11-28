package com.team.safescan.domain.model;

public final class Finding {
    private final String ruleCode;
    private final String severity;
    private final String hostLabel;
    private final String character;
    private final String codePoint;
    private final int offsetCodePoints;
    private final String comparedTo;
    private final String messageVi;

    public Finding(
            String ruleCode,
            String severity,
            String hostLabel,
            String character,
            String codePoint,
            int offsetCodePoints,
            String comparedTo,
            String messageVi) {
        this.ruleCode = ruleCode;
        this.severity = severity;
        this.hostLabel = hostLabel;
        this.character = character;
        this.codePoint = codePoint;
        this.offsetCodePoints = offsetCodePoints;
        this.comparedTo = comparedTo;
        this.messageVi = messageVi;
    }

    public String getRuleCode() {
        return ruleCode;
    }

    public String getSeverity() {
        return severity;
    }

    public String getHostLabel() {
        return hostLabel;
    }

    public String getCharacter() {
        return character;
    }

    public String getCodePoint() {
        return codePoint;
    }

    public int getOffsetCodePoints() {
        return offsetCodePoints;
    }

    public String getComparedTo() {
        return comparedTo;
    }

    public String getMessageVi() {
        return messageVi;
    }
}
