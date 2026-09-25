package com.redaction.service;

import com.redaction.detector.PIIDetectorEngine;
import com.redaction.model.*;
import com.redaction.redactor.RedactionService;

import java.util.*;

/**
 * Service that protects form data by detecting and redacting PII
 * BEFORE submission. Implements the "Detect First, Protect Before Processing" principle.
 *
 * The key flow:
 *   SecureForm (raw PII) → detect → redact → ProtectedForm (safe data) → submit
 *
 * The original PII is NEVER passed to the submission layer.
 */
public class FormProtectionService {

    /**
     * Protect a SecureForm by scanning all fields, detecting PII,
     * and producing a ProtectedForm with redacted values only.
     *
     * @param form   The raw form with original user data
     * @param config Redaction configuration (mask style, categories, etc.)
     * @return A ProtectedForm containing only redacted values
     */
    public static ProtectedForm protect(SecureForm form, RedactionConfig config) {
        String scanId = ScanHistory.nextScanId();
        long startTime = System.currentTimeMillis();

        Map<String, String> originalFields = form.toFieldMap();
        Map<String, String> protectedFields = new LinkedHashMap<>();
        Map<String, ProtectedForm.FieldProtectionDetail> fieldDetails = new LinkedHashMap<>();

        int totalDetected = 0;
        int totalRedacted = 0;
        String highestRisk = "LOW";
        Map<String, Integer> categoryBreakdown = new LinkedHashMap<>();

        // Map field names to expected PII categories for contextual detection
        Map<String, String> fieldCategoryHints = getFieldCategoryHints();

        for (Map.Entry<String, String> entry : originalFields.entrySet()) {
            String fieldName = entry.getKey();
            String value = entry.getValue();

            // Detect PII in this field value
            List<PIIEntity> detected = PIIDetectorEngine.detect(value, config);

            // Also apply contextual field-level detection
            String hintCategory = fieldCategoryHints.get(fieldName);
            if (detected.isEmpty() && hintCategory != null) {
                // If regex detection missed it but the field name implies PII, add contextual detection
                PIIEntity contextEntity = createContextualEntity(fieldName, value, hintCategory);
                if (contextEntity != null) {
                    detected = new ArrayList<>();
                    detected.add(contextEntity);
                }
            }

            if (!detected.isEmpty()) {
                // PII found — redact the entire field value
                RedactionResult result = RedactionService.process(value, config);
                String redactedValue = result.getRedactedText();

                // Use highest confidence entity for the field detail
                PIIEntity primaryEntity = detected.stream()
                    .max(Comparator.comparingDouble(PIIEntity::getConfidence))
                    .orElse(detected.get(0));

                PIIConfidence confidence = PIIConfidence.fromScore(primaryEntity.getConfidence());
                String riskLevel = getRiskLevel(primaryEntity.getCategory());

                fieldDetails.put(fieldName, new ProtectedForm.FieldProtectionDetail(
                    fieldName, true, primaryEntity.getCategory(),
                    confidence.getLabel(), riskLevel, redactedValue
                ));

                protectedFields.put(fieldName, redactedValue);
                totalDetected += detected.size();
                totalRedacted += detected.size();

                // Track category breakdown
                for (PIIEntity e : detected) {
                    categoryBreakdown.merge(e.getCategory(), 1, Integer::sum);
                }

                // Track highest risk
                highestRisk = getHigherRisk(highestRisk, riskLevel);
            } else {
                // No PII detected — pass value through unchanged
                protectedFields.put(fieldName, value);
                fieldDetails.put(fieldName, new ProtectedForm.FieldProtectionDetail(
                    fieldName, false, "NONE", "N/A", "NONE", value
                ));
            }
        }

        long processingTime = System.currentTimeMillis() - startTime;

        // Record scan in history (no raw PII stored)
        String status = totalDetected == totalRedacted && totalDetected > 0 ? "PROTECTED" :
                        totalDetected == 0 ? "CLEAN" : "PARTIAL";
        ScanHistory.addRecord(new ScanHistory.ScanRecord(
            scanId, "form", totalDetected, totalRedacted,
            highestRisk, status, categoryBreakdown, processingTime
        ));

        return new ProtectedForm(
            protectedFields, fieldDetails,
            totalDetected, totalRedacted,
            highestRisk, scanId
        );
    }

    /**
     * Simulate protected submission — receives ONLY the ProtectedForm.
     * The original PII is NOT accessible here.
     */
    public static Map<String, Object> submitProtected(ProtectedForm protectedForm) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("scanId", protectedForm.getScanId());
        result.put("status", protectedForm.getProtectionStatus());
        result.put("submittedFields", protectedForm.getProtectedFields());
        result.put("totalPIIProtected", protectedForm.getTotalPIIRedacted());
        result.put("originalPIIStored", false);
        result.put("submissionMode", "PROTECTED_DATA_ONLY");
        result.put("timestamp", protectedForm.getTimestamp());
        return result;
    }

    /**
     * Maps form field names to expected PII categories.
     */
    private static Map<String, String> getFieldCategoryHints() {
        Map<String, String> hints = new LinkedHashMap<>();
        hints.put("Full Name", "NAME");
        hints.put("Date of Birth", "DOB");
        hints.put("Phone Number", "PHONE");
        hints.put("Alternate Phone", "PHONE");
        hints.put("Email", "EMAIL");
        hints.put("Address", "ADDRESS");
        hints.put("Pincode", "ADDRESS");
        hints.put("Aadhaar Number", "AADHAR");
        hints.put("PAN Number", "PAN");
        hints.put("Bank Account Number", "BANK_ACCOUNT");
        hints.put("IFSC Code", "IFSC");
        hints.put("Emergency Contact", "PHONE");
        return hints;
    }

    /**
     * Create a contextual PII entity based on field name hint.
     */
    private static PIIEntity createContextualEntity(String fieldName, String value, String category) {
        if (value == null || value.trim().isEmpty()) return null;

        // Only create contextual entity for fields that clearly imply PII
        double confidence = 0.80;
        String explanation = "Contextual detection: Field '" + fieldName + "' implies " + category;

        return new PIIEntity(
            "context-" + fieldName.hashCode(), category, value,
            0, value.length(), confidence, explanation
        );
    }

    private static String getRiskLevel(String category) {
        return switch (category) {
            case "AADHAR", "PAN", "SSN", "CREDIT_CARD", "BANK_ACCOUNT", "PASSPORT" -> "CRITICAL";
            case "NAME", "PHONE", "EMAIL", "DOB", "DRIVING_LICENCE", "EMERGENCY_CONTACT" -> "HIGH";
            case "ADDRESS", "IFSC", "PINCODE" -> "MEDIUM";
            default -> "LOW";
        };
    }

    private static String getHigherRisk(String current, String candidate) {
        Map<String, Integer> order = Map.of(
            "NONE", 0, "LOW", 1, "MEDIUM", 2, "HIGH", 3, "CRITICAL", 4
        );
        int currentLevel = order.getOrDefault(current, 0);
        int candidateLevel = order.getOrDefault(candidate, 0);
        return candidateLevel > currentLevel ? candidate : current;
    }
}
