package com.redaction.util;

import java.util.UUID;

/**
 * Privacy-safe logger. NEVER logs raw user text, uploaded document content,
 * or detected PII values. Logs metadata only: request IDs, routes, status codes,
 * scan IDs, entity counts, and safe error categories.
 */
public class PrivacyLogger {

    public static void logRequest(String method, String path, int status, long durationMs) {
        String reqId = UUID.randomUUID().toString().substring(0, 8);
        System.out.printf("[PRIVACY_SAFE_LOG] ID: %s | Method: %s | Path: %s | Status: %d | Duration: %dms%n",
            reqId, sanitizeToken(method), sanitizePath(path), status, durationMs);
    }

    /**
     * Log a PII scan event without exposing any raw PII.
     */
    public static void logScan(String operation, String scanId, int piiCount, String status) {
        System.out.printf("[PRIVACY_SAFE_LOG] Operation: %s | ScanID: %s | PII_COUNT: %d | Status: %s%n",
            sanitizeToken(operation), sanitizeToken(scanId), piiCount, sanitizeToken(status));
    }

    /**
     * Log a PII detection event — category only, no raw values.
     */
    public static void logDetection(String scanId, String piiType, String action) {
        System.out.printf("[PRIVACY_SAFE_LOG] ScanID: %s | PII_TYPE: %s | ACTION: %s%n",
            sanitizeToken(scanId), sanitizeToken(piiType), sanitizeToken(action));
    }

    /**
     * Log operational metadata/warnings without user payloads or exception messages that may contain PII.
     */
    public static void logWarning(String component, String reasonCode) {
        System.err.printf("[PRIVACY_SAFE_WARN] Component: %s | Code: %s%n",
            sanitizeToken(component), sanitizeToken(reasonCode));
    }

    public static void logInfo(String message) {
        System.out.println("[SYSTEM] " + message);
    }

    private static String sanitizePath(String path) {
        if (path == null) return "/";
        int q = path.indexOf('?');
        String clean = (q >= 0 ? path.substring(0, q) : path).replaceAll("[\\r\\n\\t]", "_");
        return clean.length() > 120 ? clean.substring(0, 120) : clean;
    }

    private static String sanitizeToken(String token) {
        if (token == null) return "unknown";
        return token.replaceAll("[^A-Za-z0-9_./-]", "_");
    }
}
