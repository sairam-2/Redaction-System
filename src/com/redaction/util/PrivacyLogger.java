package com.redaction.util;

import java.util.UUID;

/**
 * Privacy-safe logger. NEVER logs raw PII values.
 * Only logs metadata: PII TYPE, STATUS, scan IDs, processing times.
 */
public class PrivacyLogger {

    public static void logRequest(String method, String path, int status, long durationMs) {
        String reqId = UUID.randomUUID().toString().substring(0, 8);
        System.out.printf("[PRIVACY_SAFE_LOG] ID: %s | Method: %s | Path: %s | Status: %d | Duration: %dms%n",
            reqId, method, path, status, durationMs);
    }

    /**
     * Log a PII scan event without exposing any raw PII.
     */
    public static void logScan(String operation, String scanId, int piiCount, String status) {
        System.out.printf("[PRIVACY_SAFE_LOG] Operation: %s | ScanID: %s | PII_COUNT: %d | Status: %s%n",
            operation, scanId, piiCount, status);
    }

    /**
     * Log a PII detection event — category only, no raw values.
     */
    public static void logDetection(String scanId, String piiType, String action) {
        System.out.printf("[PRIVACY_SAFE_LOG] ScanID: %s | PII_TYPE: %s | ACTION: %s%n",
            scanId, piiType, action);
    }
}
