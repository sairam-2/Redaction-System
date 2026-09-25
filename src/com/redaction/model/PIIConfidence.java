package com.redaction.model;

/**
 * Confidence level for PII detection results.
 */
public enum PIIConfidence {
    HIGH("HIGH", 0.85),
    MEDIUM("MEDIUM", 0.65),
    LOW("LOW", 0.0);

    private final String label;
    private final double threshold;

    PIIConfidence(String label, double threshold) {
        this.label = label;
        this.threshold = threshold;
    }

    public String getLabel() { return label; }
    public double getThreshold() { return threshold; }

    /**
     * Determine confidence level from a numeric score (0.0 - 1.0).
     */
    public static PIIConfidence fromScore(double score) {
        if (score >= HIGH.threshold) return HIGH;
        if (score >= MEDIUM.threshold) return MEDIUM;
        return LOW;
    }
}
