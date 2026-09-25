package com.redaction.service;

import com.redaction.model.PIIEntity;

import java.util.*;

/**
 * Analyzes the risk level of detected PII entities.
 * Produces a risk summary with overall risk, per-category risk, and recommendations.
 */
public class RiskAnalyzer {

    /**
     * Analyze a list of detected PII entities and return a risk analysis.
     */
    public static Map<String, Object> analyze(List<PIIEntity> entities) {
        Map<String, Object> analysis = new LinkedHashMap<>();

        if (entities == null || entities.isEmpty()) {
            analysis.put("overallRisk", "NONE");
            analysis.put("riskScore", 0);
            analysis.put("message", "No PII detected. Data is safe.");
            analysis.put("categoryRisks", Collections.emptyList());
            analysis.put("recommendations", Collections.emptyList());
            return analysis;
        }

        // Calculate per-category risk
        Map<String, List<PIIEntity>> byCategory = new LinkedHashMap<>();
        for (PIIEntity e : entities) {
            byCategory.computeIfAbsent(e.getCategory(), k -> new ArrayList<>()).add(e);
        }

        List<Map<String, Object>> categoryRisks = new ArrayList<>();
        int totalRiskScore = 0;

        for (Map.Entry<String, List<PIIEntity>> entry : byCategory.entrySet()) {
            String category = entry.getKey();
            List<PIIEntity> catEntities = entry.getValue();

            int categoryRiskScore = getCategoryWeight(category) * catEntities.size();
            String categoryRisk = scoreToLevel(categoryRiskScore);

            Map<String, Object> catRisk = new LinkedHashMap<>();
            catRisk.put("category", category);
            catRisk.put("count", catEntities.size());
            catRisk.put("risk", categoryRisk);
            catRisk.put("score", categoryRiskScore);
            categoryRisks.add(catRisk);

            totalRiskScore += categoryRiskScore;
        }

        // Sort by score descending
        categoryRisks.sort((a, b) -> Integer.compare((int) b.get("score"), (int) a.get("score")));

        // Overall risk level
        String overallRisk;
        if (totalRiskScore >= 30) overallRisk = "CRITICAL";
        else if (totalRiskScore >= 15) overallRisk = "HIGH";
        else if (totalRiskScore >= 5) overallRisk = "MEDIUM";
        else overallRisk = "LOW";

        // Generate recommendations
        List<String> recommendations = generateRecommendations(byCategory);

        analysis.put("overallRisk", overallRisk);
        analysis.put("riskScore", totalRiskScore);
        analysis.put("totalPII", entities.size());
        analysis.put("uniqueCategories", byCategory.size());
        analysis.put("categoryRisks", categoryRisks);
        analysis.put("recommendations", recommendations);
        analysis.put("message", getRiskMessage(overallRisk, entities.size()));

        return analysis;
    }

    private static int getCategoryWeight(String category) {
        return switch (category) {
            case "AADHAR", "SSN", "PASSPORT" -> 10;
            case "PAN", "CREDIT_CARD", "BANK_ACCOUNT" -> 8;
            case "PHONE", "EMAIL", "DOB" -> 5;
            case "NAME", "DRIVING_LICENCE" -> 4;
            case "ADDRESS", "IFSC" -> 3;
            case "IP_ADDRESS", "URL", "PINCODE" -> 2;
            default -> 3;
        };
    }

    private static String scoreToLevel(int score) {
        if (score >= 15) return "CRITICAL";
        if (score >= 8) return "HIGH";
        if (score >= 4) return "MEDIUM";
        return "LOW";
    }

    private static String getRiskMessage(String risk, int count) {
        return switch (risk) {
            case "CRITICAL" -> count + " PII items detected with CRITICAL risk. Immediate protection required.";
            case "HIGH" -> count + " PII items detected with HIGH risk. Strong protection recommended.";
            case "MEDIUM" -> count + " PII items detected with MEDIUM risk. Protection advised.";
            case "LOW" -> count + " PII items detected with LOW risk. Basic protection suggested.";
            default -> "No significant PII risk detected.";
        };
    }

    private static List<String> generateRecommendations(Map<String, List<PIIEntity>> byCategory) {
        List<String> recs = new ArrayList<>();

        if (byCategory.containsKey("AADHAR") || byCategory.containsKey("SSN")) {
            recs.add("Government ID numbers detected — use full masking to prevent identity theft.");
        }
        if (byCategory.containsKey("CREDIT_CARD") || byCategory.containsKey("BANK_ACCOUNT")) {
            recs.add("Financial data detected — ensure end-to-end encryption and full redaction.");
        }
        if (byCategory.containsKey("EMAIL") && byCategory.containsKey("PHONE")) {
            recs.add("Multiple contact channels detected — combined data increases phishing risk.");
        }
        if (byCategory.containsKey("ADDRESS") && byCategory.containsKey("NAME")) {
            recs.add("Name + Address combination detected — this could enable physical targeting.");
        }
        if (byCategory.containsKey("DOB")) {
            recs.add("Date of birth detected — commonly used for identity verification fraud.");
        }
        if (byCategory.size() >= 4) {
            recs.add("Multiple PII categories present — consider full data redaction before any sharing.");
        }
        if (recs.isEmpty()) {
            recs.add("Apply standard redaction before processing or sharing data.");
        }

        return recs;
    }
}
