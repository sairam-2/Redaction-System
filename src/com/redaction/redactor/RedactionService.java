package com.redaction.redactor;

import com.redaction.detector.PIIDetectorEngine;
import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;
import com.redaction.model.RedactionResult;

import java.util.*;

public class RedactionService {

    public static RedactionResult process(String text, RedactionConfig config) {
        long startTime = System.currentTimeMillis();

        List<PIIEntity> detected = PIIDetectorEngine.detect(text, config);

        List<PIIEntity> activeEntities = new ArrayList<>();
        for (PIIEntity e : detected) {
            if (!e.isIgnored()) {
                activeEntities.add(e);
            }
        }

        StringBuilder redacted = new StringBuilder();
        int lastIdx = 0;
        Map<String, Object> stats = new HashMap<>();
        Map<String, Integer> categoryBreakdown = new HashMap<>();

        for (PIIEntity entity : activeEntities) {
            redacted.append(text, lastIdx, entity.getStart());

            String mask = getMask(entity, config.getMaskStyle());
            redacted.append(mask);

            lastIdx = entity.getEnd();

            String cat = entity.getCategory();
            categoryBreakdown.put(cat, categoryBreakdown.getOrDefault(cat, 0) + 1);
        }

        redacted.append(text.substring(lastIdx));

        long durationMs = System.currentTimeMillis() - startTime;

        stats.put("totalDetected", detected.size());
        stats.put("totalRedacted", activeEntities.size());
        stats.put("processingTimeMs", durationMs);
        stats.put("categoryBreakdown", categoryBreakdown);

        return new RedactionResult(text, redacted.toString(), detected, stats);
    }

    private static String getMask(PIIEntity entity, String maskStyle) {
        if ("CATEGORY".equalsIgnoreCase(maskStyle)) {
            return "[" + entity.getCategory() + "]";
        } else if ("BLACKOUT".equalsIgnoreCase(maskStyle)) {
            int len = Math.max(4, entity.getText().length());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < len; i++) sb.append("█");
            return sb.toString();
        } else if ("PARTIAL".equalsIgnoreCase(maskStyle)) {
            return getPartialMask(entity.getText(), entity.getCategory());
        } else if ("REDACTED".equalsIgnoreCase(maskStyle)) {
            return "[REDACTED]";
        } else {
            // Default & STARS mode: Hide details with stars (*), keeping last 4 digits visible for numbers/Aadhaar/phones
            String cat = entity.getCategory();
            if ("PHONE".equalsIgnoreCase(cat) || "AADHAR".equalsIgnoreCase(cat) || "SSN".equalsIgnoreCase(cat) || "CREDIT_CARD".equalsIgnoreCase(cat) || "BANK_ACCOUNT".equalsIgnoreCase(cat) || "GOVT_ID".equalsIgnoreCase(cat)) {
                return getNumberStarMask(entity.getText());
            }
            return getStarMask(entity.getText());
        }
    }

    private static String getStarMask(String text) {
        if (text == null || text.isEmpty()) return "***";
        StringBuilder sb = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (Character.isLetterOrDigit(c)) {
                sb.append('*');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String getNumberStarMask(String text) {
        if (text == null || text.isEmpty()) return "****";
        String digitsOnly = text.replaceAll("\\D", "");
        if (digitsOnly.length() <= 4) {
            return text.replaceAll("[0-9]", "*");
        }

        int digitsToMask = digitsOnly.length() - 4;
        int maskedCount = 0;

        StringBuilder sb = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (Character.isDigit(c)) {
                if (maskedCount < digitsToMask) {
                    sb.append('*');
                    maskedCount++;
                } else {
                    sb.append(c);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String getPartialMask(String text, String category) {
        if (text.length() <= 3) return "***";

        if ("EMAIL".equalsIgnoreCase(category) && text.contains("@")) {
            String[] parts = text.split("@");
            String user = parts[0];
            String domain = parts[1];
            String maskedUser = user.charAt(0) + "*".repeat(Math.max(1, user.length() - 1));
            String maskedDomain = domain.charAt(0) + "*".repeat(Math.max(1, domain.length() - 4)) + domain.substring(Math.max(0, domain.length() - 3));
            return maskedUser + "@" + maskedDomain;
        }

        return getNumberStarMask(text);
    }
}
