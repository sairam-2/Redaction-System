package com.redaction.detector.rules;

import com.redaction.model.PIIEntity;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PAN Number Detection Rule.
 * Indian PAN: 5 uppercase letters + 4 digits + 1 uppercase letter (e.g. ABCDE1234F).
 * Fourth character indicates holder type (P=Person, C=Company, H=HUF, etc.)
 */
public class PANRule implements PIIRule {
    // Contextual: "PAN: ABCDE1234F" or "PAN Number: ABCDE1234F"
    private static final Pattern CONTEXT_PAN = Pattern.compile(
        "\\b(?:PAN|pan|Pan)\\s*(?:No|Number|Card)?[\\s:.#-]*([A-Z]{5}\\d{4}[A-Z])\\b",
        Pattern.CASE_INSENSITIVE);

    // Standalone PAN pattern (exact format only)
    private static final Pattern STANDALONE_PAN = Pattern.compile(
        "\\b[A-Z]{3}[ABCFGHLJPTK][A-Z]\\d{4}[A-Z]\\b");

    @Override
    public String getCategory() {
        return "PAN";
    }

    @Override
    public List<PIIEntity> detect(String text) {
        List<PIIEntity> entities = new ArrayList<>();

        // Contextual match
        Matcher cMatcher = CONTEXT_PAN.matcher(text);
        while (cMatcher.find()) {
            String val = cMatcher.group(1).toUpperCase();
            int start = cMatcher.start(1);
            if (isValidPAN(val)) {
                entities.add(new PIIEntity(
                    "pan-context-" + start, "PAN", cMatcher.group(1),
                    start, start + val.length(), 0.97,
                    "Contextual Indian PAN Card Number"));
            }
        }

        // Standalone match
        Matcher sMatcher = STANDALONE_PAN.matcher(text);
        while (sMatcher.find()) {
            String val = sMatcher.group();
            boolean alreadyAdded = false;
            for (PIIEntity existing : entities) {
                if (sMatcher.start() >= existing.getStart() && sMatcher.end() <= existing.getEnd()) {
                    alreadyAdded = true;
                    break;
                }
            }
            if (!alreadyAdded && isValidPAN(val)) {
                entities.add(new PIIEntity(
                    "pan-" + sMatcher.start(), "PAN", val,
                    sMatcher.start(), sMatcher.end(), 0.93,
                    "Indian PAN Card Pattern (10-char alphanumeric)"));
            }
        }

        return entities;
    }

    /**
     * Basic PAN format validation:
     * - 10 characters
     * - First 5: uppercase letters
     * - Next 4: digits
     * - Last 1: uppercase letter
     * - 4th char must be valid holder type
     */
    public static boolean isValidPAN(String pan) {
        if (pan == null || pan.length() != 10) return false;
        String upper = pan.toUpperCase();
        if (!upper.matches("^[A-Z]{5}\\d{4}[A-Z]$")) return false;
        // 4th character = holder type
        char holderType = upper.charAt(3);
        return "ABCFGHLJPTK".indexOf(holderType) >= 0;
    }
}
