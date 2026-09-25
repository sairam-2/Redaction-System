package com.redaction.model;

import java.util.*;

/**
 * Security report generated after a PII scan.
 * Contains summary statistics without any raw PII values.
 */
public class SecurityReport {
    private final String scanId;
    private final long timestamp;
    private final String status; // "PROTECTED", "PARTIAL", "CLEAN"
    private final Map<String, Integer> categoryBreakdown;
    private final String overallRisk;
    private final int totalDetected;
    private final int totalRedacted;
    private final long processingTimeMs;
    private final boolean originalPIIStored;
    private final String submissionMode; // "PROTECTED_DATA_ONLY"

    public SecurityReport(String scanId, String status,
                          Map<String, Integer> categoryBreakdown,
                          String overallRisk, int totalDetected, int totalRedacted,
                          long processingTimeMs) {
        this.scanId = scanId;
        this.timestamp = System.currentTimeMillis();
        this.status = status;
        this.categoryBreakdown = Collections.unmodifiableMap(new LinkedHashMap<>(categoryBreakdown));
        this.overallRisk = overallRisk;
        this.totalDetected = totalDetected;
        this.totalRedacted = totalRedacted;
        this.processingTimeMs = processingTimeMs;
        this.originalPIIStored = false; // Never store raw PII
        this.submissionMode = "PROTECTED_DATA_ONLY";
    }

    public String getScanId() { return scanId; }
    public long getTimestamp() { return timestamp; }
    public String getStatus() { return status; }
    public Map<String, Integer> getCategoryBreakdown() { return categoryBreakdown; }
    public String getOverallRisk() { return overallRisk; }
    public int getTotalDetected() { return totalDetected; }
    public int getTotalRedacted() { return totalRedacted; }
    public long getProcessingTimeMs() { return processingTimeMs; }
    public boolean isOriginalPIIStored() { return originalPIIStored; }
    public String getSubmissionMode() { return submissionMode; }
}
