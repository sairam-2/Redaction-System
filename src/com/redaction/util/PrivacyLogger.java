package com.redaction.util;

import java.util.UUID;

public class PrivacyLogger {
    public static void logRequest(String method, String path, int status, long durationMs) {
        String reqId = UUID.randomUUID().toString().substring(0, 8);
        System.out.printf("[PRIVACY_SAFE_LOG] ID: %s | Method: %s | Path: %s | Status: %d | Duration: %dms%n",
            reqId, method, path, status, durationMs);
    }
}
