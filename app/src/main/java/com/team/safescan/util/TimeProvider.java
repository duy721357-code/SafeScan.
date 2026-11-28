package com.team.safescan.util;

import java.time.Instant;

public class TimeProvider {
    public String nowIso() {
        return Instant.now().toString();
    }
}
