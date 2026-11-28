package com.team.safescan.domain.model;

public enum OnlineStatus {
    NOT_REQUESTED,
    IN_PROGRESS,
    THREAT_FOUND,
    NO_KNOWN_THREAT,
    OFFLINE,
    TIMEOUT,
    API_ERROR
}
