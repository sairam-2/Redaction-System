package com.redaction.model;

import java.util.List;
import java.util.Map;

public class RedactionResult {
    private String originalText;
    private String redactedText;
    private List<PIIEntity> detectedEntities;
    private Map<String, Object> stats;

    public RedactionResult(String originalText, String redactedText, List<PIIEntity> detectedEntities, Map<String, Object> stats) {
        this.originalText = originalText;
        this.redactedText = redactedText;
        this.detectedEntities = detectedEntities;
        this.stats = stats;
    }

    public String getOriginalText() { return originalText; }
    public String getRedactedText() { return redactedText; }
    public List<PIIEntity> getDetectedEntities() { return detectedEntities; }
    public Map<String, Object> getStats() { return stats; }
}
