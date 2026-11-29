package com.redaction.model;

import java.util.*;

/**
 * Stores a record of a scan operation for history display.
 * Does NOT store any raw PII — only metadata.
 */
public class ScanHistory {
    private static final List<ScanRecord> history = Collections.synchronizedList(new ArrayList<>());
    private static int scanCounter = 0;

    /**
     * Generate the next scan ID.
     */
    public static synchronized String nextScanId() {
        scanCounter++;
        return String.format("SCAN-%05d", scanCounter);
    }

    /**
     * Add a scan record to history.
     */
    public static void addRecord(ScanRecord record) {
        synchronized (history) {
            history.add(0, record); // Most recent first
            // Keep only last 100 records
            while (history.size() > 100) {
                history.remove(history.size() - 1);
            }
        }
    }

    /**
     * Get all scan history records.
     */
    public static List<ScanRecord> getHistory() {
        synchronized (history) {
            return Collections.unmodifiableList(new ArrayList<>(history));
        }
    }

    /**
     * Get aggregate dashboard statistics.
     */
    public static Map<String, Object> getDashboardStats() {
        Map<String, Object> stats = new LinkedHashMap<>();
        int totalScans;
        int totalDetected = 0;
        int totalRedacted = 0;
        int formsProtected = 0;
        Map<String, Integer> categoryTotals = new LinkedHashMap<>();

        synchronized (history) {
            totalScans = history.size();
            for (ScanRecord record : history) {
                totalDetected += record.piiDetected;
                totalRedacted += record.piiRedacted;
                if ("form".equals(record.scanType) || "webform".equals(record.scanType)) {
                    formsProtected++;
                }
                for (Map.Entry<String, Integer> entry : record.categoryBreakdown.entrySet()) {
                    categoryTotals.merge(entry.getKey(), entry.getValue(), Integer::sum);
                }
            }
        }

        String riskLevel = totalDetected == 0 ? "LOW" :
                           totalDetected > totalRedacted ? "HIGH" : "PROTECTED";

        stats.put("totalScans", totalScans);
        stats.put("totalPIIDetected", totalDetected);
        stats.put("totalPIIRedacted", totalRedacted);
        stats.put("formsProtected", formsProtected);
        stats.put("riskLevel", riskLevel);
        stats.put("categoryTotals", categoryTotals);
        return stats;
    }

    /**
     * A single scan record — no raw PII stored.
     */
    public static class ScanRecord {
        public final String scanId;
        public final long timestamp;
        public final String scanType; // "text", "file", "form", "webform"
        public final int piiDetected;
        public final int piiRedacted;
        public final String riskLevel;
        public final String status; // "PROTECTED", "PARTIAL", "CLEAN"
        public final Map<String, Integer> categoryBreakdown;
        public final long processingTimeMs;

        public ScanRecord(String scanId, String scanType, int piiDetected, int piiRedacted,
                          String riskLevel, String status,
                          Map<String, Integer> categoryBreakdown, long processingTimeMs) {
            this.scanId = scanId;
            this.timestamp = System.currentTimeMillis();
            this.scanType = scanType;
            this.piiDetected = piiDetected;
            this.piiRedacted = piiRedacted;
            this.riskLevel = riskLevel;
            this.status = status;
            this.categoryBreakdown = categoryBreakdown != null ?
                    Collections.unmodifiableMap(new LinkedHashMap<>(categoryBreakdown)) :
                    Collections.emptyMap();
            this.processingTimeMs = processingTimeMs;
        }
    }
}
