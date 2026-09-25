package com.redaction.model;

import java.util.*;

/**
 * Represents the PROTECTED version of a SecureForm.
 * Contains ONLY redacted/masked values — the original PII is NOT stored.
 * This is the object that should be passed to any submission/storage layer.
 */
public class ProtectedForm {
    private final Map<String, String> protectedFields;
    private final Map<String, FieldProtectionDetail> fieldDetails;
    private final String protectionStatus; // "SAFE_TO_SUBMIT" or "PII_DETECTED"
    private final int totalPIIDetected;
    private final int totalPIIRedacted;
    private final String overallRiskLevel;
    private final String scanId;
    private final long timestamp;

    public ProtectedForm(Map<String, String> protectedFields,
                         Map<String, FieldProtectionDetail> fieldDetails,
                         int totalPIIDetected, int totalPIIRedacted,
                         String overallRiskLevel, String scanId) {
        this.protectedFields = Collections.unmodifiableMap(new LinkedHashMap<>(protectedFields));
        this.fieldDetails = Collections.unmodifiableMap(new LinkedHashMap<>(fieldDetails));
        this.totalPIIDetected = totalPIIDetected;
        this.totalPIIRedacted = totalPIIRedacted;
        this.overallRiskLevel = overallRiskLevel;
        this.scanId = scanId;
        this.timestamp = System.currentTimeMillis();
        this.protectionStatus = totalPIIDetected == totalPIIRedacted ? "SAFE_TO_SUBMIT" : "PII_DETECTED";
    }

    public Map<String, String> getProtectedFields() { return protectedFields; }
    public Map<String, FieldProtectionDetail> getFieldDetails() { return fieldDetails; }
    public String getProtectionStatus() { return protectionStatus; }
    public int getTotalPIIDetected() { return totalPIIDetected; }
    public int getTotalPIIRedacted() { return totalPIIRedacted; }
    public String getOverallRiskLevel() { return overallRiskLevel; }
    public String getScanId() { return scanId; }
    public long getTimestamp() { return timestamp; }

    /**
     * Detail for each protected field.
     */
    public static class FieldProtectionDetail {
        private final String fieldName;
        private final boolean containsPII;
        private final String detectedCategory;
        private final String confidenceLevel;
        private final String riskLevel;
        private final String redactedValue;

        public FieldProtectionDetail(String fieldName, boolean containsPII,
                                     String detectedCategory, String confidenceLevel,
                                     String riskLevel, String redactedValue) {
            this.fieldName = fieldName;
            this.containsPII = containsPII;
            this.detectedCategory = detectedCategory;
            this.confidenceLevel = confidenceLevel;
            this.riskLevel = riskLevel;
            this.redactedValue = redactedValue;
        }

        public String getFieldName() { return fieldName; }
        public boolean isContainsPII() { return containsPII; }
        public String getDetectedCategory() { return detectedCategory; }
        public String getConfidenceLevel() { return confidenceLevel; }
        public String getRiskLevel() { return riskLevel; }
        public String getRedactedValue() { return redactedValue; }
    }
}
