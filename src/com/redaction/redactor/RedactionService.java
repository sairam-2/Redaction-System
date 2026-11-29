
package com.redaction.redactor;

import com.redaction.detector.PIIDetectorEngine;
import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;
import com.redaction.model.RedactionResult;
import com.redaction.model.ScanHistory;

import java.util.*;

public class RedactionService {

    public static RedactionResult process(String text, RedactionConfig config) {
        long startTime = System.currentTimeMillis();
        String safeText = text != null ? text : "";
        RedactionConfig safeConfig = config != null ? config : new RedactionConfig();

        List<PIIEntity> detected = PIIDetectorEngine.detect(safeText, safeConfig);

        List<PIIEntity> activeEntities = new ArrayList<>();
        for (PIIEntity e : detected) {
            if (!e.isIgnored()) {
                activeEntities.add(e);
            }
        }

        StringBuilder redacted = new StringBuilder();
        int lastIdx = 0;
        int[] tokenSeq = {0};
        Map<String, Object> stats = new HashMap<>();
        Map<String, Integer> categoryBreakdown = new HashMap<>();

        for (PIIEntity entity : activeEntities) {
            redacted.append(safeText, lastIdx, entity.getStart());

            String mask = getMask(entity, safeConfig, tokenSeq);
            redacted.append(mask);

            lastIdx = entity.getEnd();

            String cat = entity.getCategory();
            categoryBreakdown.put(cat, categoryBreakdown.getOrDefault(cat, 0) + 1);
        }

        redacted.append(safeText.substring(lastIdx));

        long durationMs = System.currentTimeMillis() - startTime;

        stats.put("totalDetected", detected.size());
        stats.put("totalRedacted", activeEntities.size());
        stats.put("processingTimeMs", durationMs);
        stats.put("categoryBreakdown", categoryBreakdown);

        return new RedactionResult(safeText, redacted.toString(), detected, stats);
    }

    /**
     * Process text and record in scan history.
     */
    public static RedactionResult processAndRecord(String text, RedactionConfig config, String scanType) {
        String scanId = ScanHistory.nextScanId();
        long startTime = System.currentTimeMillis();

        RedactionResult result = process(text, config);

        long processingTime = System.currentTimeMillis() - startTime;

        @SuppressWarnings("unchecked")
        Map<String, Integer> breakdown = (Map<String, Integer>) result.getStats().get("categoryBreakdown");

        int totalDetected = (int) result.getStats().getOrDefault("totalDetected", 0);
        int totalRedacted = (int) result.getStats().getOrDefault("totalRedacted", 0);

        String riskLevel = totalDetected == 0 ? "NONE" :
                           totalDetected >= 5 ? "HIGH" :
                           totalDetected >= 2 ? "MEDIUM" : "LOW";

        String status = totalDetected == totalRedacted && totalDetected > 0 ? "PROTECTED" :
                        totalDetected == 0 ? "CLEAN" : "PARTIAL";

        ScanHistory.addRecord(new ScanHistory.ScanRecord(
            scanId, scanType, totalDetected, totalRedacted,
            riskLevel, status, breakdown, processingTime
        ));

        result.getStats().put("scanId", scanId);
        return result;
    }

    private static String getMask(PIIEntity entity, RedactionConfig config, int[] tokenSeq) {
        String maskStyle = config.getMaskStyle();
        if (maskStyle == null) maskStyle = "FULL_MASK";

        return switch (maskStyle.toUpperCase()) {
            case "PARTIAL_MASK", "PARTIAL", "STARS" -> getPartialMask(entity.getText(), entity.getCategory());
            case "CATEGORY_MASK", "CATEGORY" -> "[" + entity.getCategory() + " REDACTED]";
            case "TOKEN" -> getTokenReplacement(tokenSeq);
            case "CUSTOM" -> getCustomMask(entity.getText(), config.getCustomMaskChar());
            case "BLACKOUT" -> "█".repeat(Math.max(4, entity.getText().length()));
            case "REDACTED" -> "[REDACTED]";
            default -> getFullMask(entity.getText()); // FULL_MASK and default
        };
    }

    /**
     * Full mask: Replace every character with asterisks.
     */
    private static String getFullMask(String text) {
        if (text == null || text.isEmpty()) return "***";
        return "*".repeat(text.length());
    }

    /**
     * Partial mask: Show last 4 digits for numbers, first/last for text.
     */
    private static String getPartialMask(String text, String category) {
        if (text == null || text.length() <= 3) return "***";

        if ("EMAIL".equalsIgnoreCase(category) && text.contains("@")) {
            String[] parts = text.split("@");
            String user = parts[0];
            String domain = parts[1];
            String maskedUser = user.charAt(0) + "*".repeat(Math.max(1, user.length() - 1));
            String maskedDomain = domain.charAt(0) + "*".repeat(Math.max(1, domain.length() - 4)) + domain.substring(Math.max(0, domain.length() - 3));
            return maskedUser + "@" + maskedDomain;
        }

        // For numeric types, show last 4 digits
        String digits = text.replaceAll("\\D", "");
        if (digits.length() >= 4 && isNumericCategory(category)) {
            return "*".repeat(text.length() - 4) + text.substring(text.length() - 4);
        }

        // For text, show first and last char
        if (text.length() > 2) {
            return text.charAt(0) + "*".repeat(text.length() - 2) + text.charAt(text.length() - 1);
        }
        return "*".repeat(text.length());
    }

    /**
     * Token replacement: Replace with sequential per-request token.
     */
    private static String getTokenReplacement(int[] tokenSeq) {
        tokenSeq[0]++;
        return String.format("[PII_%03d]", tokenSeq[0]);
    }

    /**
     * Custom mask using user-specified character.
     */
    private static String getCustomMask(String text, String maskChar) {
        if (maskChar == null || maskChar.isEmpty()) maskChar = "*";
        String ch = maskChar.substring(0, 1);
        return ch.repeat(Math.max(4, text != null ? text.length() : 4));
    }

    /**
     * Retained for backward compatibility; tokens are now scoped per request.
     */
    public static void resetTokenCounter() {
        // No-op: tokens are scoped per RedactionService.process invocation
    }

    private static boolean isNumericCategory(String category) {
        return Set.of("PHONE", "AADHAR", "SSN", "CREDIT_CARD", "BANK_ACCOUNT",
                       "GOVT_ID", "PAN", "IFSC", "PINCODE").contains(category);
    }
}
