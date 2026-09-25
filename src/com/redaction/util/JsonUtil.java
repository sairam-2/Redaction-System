package com.redaction.util;

import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;
import com.redaction.model.RedactionResult;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class JsonUtil {

    public static String parseString(String json, String key) {
        if (json == null) return null;
        int keyIdx = json.indexOf("\"" + key + "\"");
        if (keyIdx == -1) return null;
        int colonIdx = json.indexOf(":", keyIdx);
        if (colonIdx == -1) return null;
        int startQuote = json.indexOf("\"", colonIdx + 1);
        if (startQuote == -1) return null;

        // Check for null value
        String afterColon = json.substring(colonIdx + 1, Math.min(colonIdx + 10, json.length())).trim();
        if (afterColon.startsWith("null")) return null;

        StringBuilder sb = new StringBuilder();
        boolean escaped = false;
        for (int i = startQuote + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escaped) {
                if (c == 'n') sb.append('\n');
                else if (c == 't') sb.append('\t');
                else if (c == 'r') sb.append('\r');
                else sb.append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return sb.toString();
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    public static RedactionConfig parseConfig(String jsonStr) {
        RedactionConfig config = new RedactionConfig();
        if (jsonStr == null || jsonStr.trim().isEmpty()) {
            return config;
        }

        try {
            List<String> categories = parseArrayField(jsonStr, "categories");
            if (categories != null && !categories.isEmpty()) {
                config.setCategories(categories);
            }

            String maskStyle = parseString(jsonStr, "maskStyle");
            if (maskStyle != null) {
                config.setMaskStyle(maskStyle);
            }

            List<String> customKeywords = parseArrayField(jsonStr, "customKeywords");
            if (customKeywords != null) {
                config.setCustomKeywords(customKeywords);
            }

            List<String> customRegex = parseArrayField(jsonStr, "customRegexPatterns");
            if (customRegex != null) {
                config.setCustomRegexPatterns(customRegex);
            }

            List<String> whitelist = parseArrayField(jsonStr, "whitelistTerms");
            if (whitelist != null) {
                config.setWhitelistTerms(whitelist);
            }

            String sensitivity = parseString(jsonStr, "sensitivity");
            if (sensitivity != null) {
                config.setSensitivity(sensitivity);
            }

            String customMaskChar = parseString(jsonStr, "customMaskChar");
            if (customMaskChar != null) {
                config.setCustomMaskChar(customMaskChar);
            }
        } catch (Exception e) {
            System.err.println("JSON parse warning: " + e.getMessage());
        }

        return config;
    }

    public static String toJson(RedactionResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"originalText\":").append(escapeJson(result.getOriginalText())).append(",");
        sb.append("\"redactedText\":").append(escapeJson(result.getRedactedText())).append(",");

        sb.append("\"detectedEntities\":[");
        List<PIIEntity> entities = result.getDetectedEntities();
        for (int i = 0; i < entities.size(); i++) {
            PIIEntity e = entities.get(i);
            sb.append("{");
            sb.append("\"id\":").append(escapeJson(e.getId())).append(",");
            sb.append("\"category\":").append(escapeJson(e.getCategory())).append(",");
            sb.append("\"text\":").append(escapeJson(e.getText())).append(",");
            sb.append("\"start\":").append(e.getStart()).append(",");
            sb.append("\"end\":").append(e.getEnd()).append(",");
            sb.append("\"confidence\":").append(e.getConfidence()).append(",");
            sb.append("\"explanation\":").append(escapeJson(e.getExplanation())).append(",");
            sb.append("\"ignored\":").append(e.isIgnored());
            sb.append("}");
            if (i < entities.size() - 1) sb.append(",");
        }
        sb.append("],");

        sb.append("\"stats\":{");
        Map<String, Object> stats = result.getStats();
        sb.append("\"totalDetected\":").append(stats.get("totalDetected")).append(",");
        sb.append("\"totalRedacted\":").append(stats.get("totalRedacted")).append(",");
        sb.append("\"processingTimeMs\":").append(stats.get("processingTimeMs")).append(",");

        if (stats.get("scanId") != null) {
            sb.append("\"scanId\":\"").append(stats.get("scanId")).append("\",");
        }

        sb.append("\"categoryBreakdown\":{");
        @SuppressWarnings("unchecked")
        Map<String, Integer> breakdown = (Map<String, Integer>) stats.get("categoryBreakdown");
        if (breakdown != null) {
            int count = 0;
            for (Map.Entry<String, Integer> entry : breakdown.entrySet()) {
                sb.append(escapeJson(entry.getKey())).append(":").append(entry.getValue());
                count++;
                if (count < breakdown.size()) sb.append(",");
            }
        }
        sb.append("}");
        sb.append("}");

        sb.append("}");
        return sb.toString();
    }

    /**
     * Convert a Map to JSON string. Handles nested maps, lists, numbers, booleans, and strings.
     */
    @SuppressWarnings("unchecked")
    public static String mapToJson(Map<String, ?> map) {
        if (map == null) return "{}";
        StringBuilder sb = new StringBuilder("{");
        int count = 0;
        for (Map.Entry<String, ?> entry : map.entrySet()) {
            if (count > 0) sb.append(",");
            sb.append(escapeJson(entry.getKey())).append(":");
            sb.append(valueToJson(entry.getValue()));
            count++;
        }
        sb.append("}");
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    public static String valueToJson(Object value) {
        if (value == null) return "null";
        if (value instanceof String) return escapeJson((String) value);
        if (value instanceof Number) return value.toString();
        if (value instanceof Boolean) return value.toString();
        if (value instanceof Map) return mapToJson((Map<String, ?>) value);
        if (value instanceof List) {
            List<?> list = (List<?>) value;
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(valueToJson(list.get(i)));
            }
            sb.append("]");
            return sb.toString();
        }
        return escapeJson(value.toString());
    }

    public static String escapeJson(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < ' ') {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append("\"");
        return sb.toString();
    }

    private static List<String> parseArrayField(String json, String field) {
        Pattern p = Pattern.compile("\"" + field + "\"\\s*:\\s*\\[([^\\]]*)\\]");
        Matcher m = p.matcher(json);
        if (m.find()) {
            String content = m.group(1);
            List<String> list = new ArrayList<>();
            Matcher itemMatcher = Pattern.compile("\"([^\"]+)\"").matcher(content);
            while (itemMatcher.find()) {
                list.add(itemMatcher.group(1));
            }
            return list;
        }
        return null;
    }
}
