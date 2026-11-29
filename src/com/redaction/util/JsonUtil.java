package com.redaction.util;

import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;
import com.redaction.model.RedactionResult;

import java.util.*;

/**
 * Strict RFC 8259 JSON parser and serializer with zero external dependencies.
 * Rejects malformed JSON and avoids substring/indexOf matching bugs.
 */
public class JsonUtil {

    private static final int MAX_DEPTH = 32;

    /**
     * Parses a JSON object into a Map. Throws IllegalArgumentException if malformed or not a JSON object.
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObjectStrict(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("Empty JSON payload");
        }
        Parser parser = new Parser(json);
        Object val = parser.parseRoot();
        if (!(val instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("Expected a JSON object");
        }
        return (Map<String, Object>) val;
    }

    public static String getString(Map<String, Object> obj, String key) {
        if (obj == null || key == null) return null;
        Object val = obj.get(key);
        if (val == null) return null;
        if (val instanceof String s) return s;
        throw new IllegalArgumentException("Field '" + key + "' must be a string");
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> getObject(Map<String, Object> obj, String key) {
        if (obj == null || key == null) return null;
        Object val = obj.get(key);
        if (val == null) return null;
        if (val instanceof Map<?, ?>) return (Map<String, Object>) val;
        throw new IllegalArgumentException("Field '" + key + "' must be an object");
    }

    @SuppressWarnings("unchecked")
    public static List<String> getStringList(Map<String, Object> obj, String key) {
        if (obj == null || key == null) return null;
        Object val = obj.get(key);
        if (val == null) return null;
        if (!(val instanceof List<?> rawList)) {
            throw new IllegalArgumentException("Field '" + key + "' must be an array");
        }
        List<String> out = new ArrayList<>(rawList.size());
        for (Object item : rawList) {
            if (item instanceof String s) {
                out.add(s);
            } else if (item != null) {
                throw new IllegalArgumentException("Array '" + key + "' must contain strings only");
            }
        }
        return out;
    }

    /**
     * Backward-compatible helper that parses a JSON string field safely.
     */
    public static String parseString(String json, String key) {
        if (json == null || json.isBlank()) return null;
        try {
            Map<String, Object> map = parseObjectStrict(json);
            Object v = map.get(key);
            return v instanceof String s ? s : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Parses RedactionConfig from a Map (or defaults if null).
     */
    public static RedactionConfig parseConfig(Map<String, Object> map) {
        RedactionConfig config = new RedactionConfig();
        if (map == null || map.isEmpty()) {
            return config;
        }

        List<String> categories = getStringList(map, "categories");
        if (categories != null && !categories.isEmpty()) {
            config.setCategories(categories);
        }

        String maskStyle = getString(map, "maskStyle");
        if (maskStyle != null) {
            config.setMaskStyle(maskStyle);
        }

        List<String> customKeywords = getStringList(map, "customKeywords");
        if (customKeywords != null) {
            config.setCustomKeywords(customKeywords);
        }

        List<String> customRegex = getStringList(map, "customRegexPatterns");
        if (customRegex != null) {
            config.setCustomRegexPatterns(customRegex);
        }

        List<String> whitelist = getStringList(map, "whitelistTerms");
        if (whitelist != null) {
            config.setWhitelistTerms(whitelist);
        }

        String sensitivity = getString(map, "sensitivity");
        if (sensitivity != null) {
            config.setSensitivity(sensitivity);
        }

        String customMaskChar = getString(map, "customMaskChar");
        if (customMaskChar != null) {
            config.setCustomMaskChar(customMaskChar);
        }

        return config;
    }

    public static RedactionConfig parseConfig(String jsonStr) {
        if (jsonStr == null || jsonStr.trim().isEmpty()) {
            return new RedactionConfig();
        }
        try {
            return parseConfig(parseObjectStrict(jsonStr));
        } catch (IllegalArgumentException e) {
            PrivacyLogger.logWarning("JsonUtil", "INVALID_CONFIG_JSON");
            return new RedactionConfig();
        }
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

        sb.append("\"stats\":").append(mapToJson(result.getStats()));
        sb.append("}");
        return sb.toString();
    }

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
        if (value instanceof String s) return escapeJson(s);
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        if (value instanceof Map<?, ?> m) return mapToJson((Map<String, ?>) m);
        if (value instanceof List<?> list) {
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
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < ' ') {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append("\"");
        return sb.toString();
    }

    // ───────────────────────────────────────────────────────
    //  RFC 8259 Recursive-Descent Parser
    // ───────────────────────────────────────────────────────
    private static final class Parser {
        private final String src;
        private int pos;

        Parser(String src) {
            this.src = src;
            this.pos = 0;
        }

        Object parseRoot() {
            skipWhitespace();
            Object val = parseValue(0);
            skipWhitespace();
            if (pos < src.length()) {
                throw new IllegalArgumentException("Unexpected trailing characters in JSON");
            }
            return val;
        }

        private Object parseValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("JSON nesting exceeds maximum depth");
            }
            skipWhitespace();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObject(depth + 1);
                case '[' -> parseArray(depth + 1);
                case '"' -> parseStringLiteral();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumber();
                    }
                    throw new IllegalArgumentException("Unexpected character in JSON at position " + pos);
                }
            };
        }

        private Map<String, Object> parseObject(int depth) {
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (!peek('"')) {
                    throw new IllegalArgumentException("Expected JSON object key at position " + pos);
                }
                String key = parseStringLiteral();
                skipWhitespace();
                expect(':');
                Object value = parseValue(depth);
                map.put(key, value);
                skipWhitespace();
                if (peek(',')) {
                    pos++;
                } else if (peek('}')) {
                    pos++;
                    return map;
                } else {
                    throw new IllegalArgumentException("Expected ',' or '}' in JSON object at position " + pos);
                }
            }
        }

        private List<Object> parseArray(int depth) {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue(depth));
                skipWhitespace();
                if (peek(',')) {
                    pos++;
                } else if (peek(']')) {
                    pos++;
                    return list;
                } else {
                    throw new IllegalArgumentException("Expected ',' or ']' in JSON array at position " + pos);
                }
            }
        }

        private String parseStringLiteral() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("Unescaped control character in JSON string");
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence in JSON string");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Incomplete unicode escape in JSON string");
                            }
                            String hex = src.substring(pos, pos + 4);
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException e) {
                                throw new IllegalArgumentException("Invalid unicode escape in JSON string");
                            }
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape sequence in JSON string");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Object parseLiteral(String literal, Object value) {
            if (src.startsWith(literal, pos)) {
                pos += literal.length();
                return value;
            }
            throw new IllegalArgumentException("Invalid JSON literal at position " + pos);
        }

        private Number parseNumber() {
            int start = pos;
            if (peek('-')) pos++;
            if (pos >= src.length() || !Character.isDigit(src.charAt(pos))) {
                throw new IllegalArgumentException("Invalid JSON number at position " + start);
            }
            if (src.charAt(pos) == '0') {
                pos++;
                if (pos < src.length() && Character.isDigit(src.charAt(pos))) {
                    throw new IllegalArgumentException("Leading zero in JSON number");
                }
            } else {
                while (pos < src.length() && Character.isDigit(src.charAt(pos))) pos++;
            }
            boolean isDecimal = false;
            if (peek('.')) {
                isDecimal = true;
                pos++;
                if (pos >= src.length() || !Character.isDigit(src.charAt(pos))) {
                    throw new IllegalArgumentException("Invalid fraction in JSON number");
                }
                while (pos < src.length() && Character.isDigit(src.charAt(pos))) pos++;
            }
            if (peek('e') || peek('E')) {
                isDecimal = true;
                pos++;
                if (peek('+') || peek('-')) pos++;
                if (pos >= src.length() || !Character.isDigit(src.charAt(pos))) {
                    throw new IllegalArgumentException("Invalid exponent in JSON number");
                }
                while (pos < src.length() && Character.isDigit(src.charAt(pos))) pos++;
            }
            String numStr = src.substring(start, pos);
            try {
                return isDecimal ? Double.parseDouble(numStr) : Long.parseLong(numStr);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Out-of-range JSON number");
            }
        }

        private void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private boolean peek(char expected) {
            return pos < src.length() && src.charAt(pos) == expected;
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at position " + pos);
            }
            pos++;
        }
    }
}
