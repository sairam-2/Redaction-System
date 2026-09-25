package com.redaction.detector.rules;

import com.redaction.model.PIIEntity;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * IFSC Code Detection Rule.
 * Indian IFSC: 4 uppercase letters (bank) + 0 + 6 alphanumeric characters.
 * Example: SBIN0001234, HDFC0000001
 */
public class IFSCRule implements PIIRule {
    private static final Pattern CONTEXT_IFSC = Pattern.compile(
        "\\b(?:IFSC|ifsc)[\\s:.#-]*([A-Z]{4}0[A-Z0-9]{6})\\b",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern STANDALONE_IFSC = Pattern.compile(
        "\\b[A-Z]{4}0[A-Z0-9]{6}\\b");

    @Override
    public String getCategory() {
        return "IFSC";
    }

    @Override
    public List<PIIEntity> detect(String text) {
        List<PIIEntity> entities = new ArrayList<>();

        // Contextual match
        Matcher cMatcher = CONTEXT_IFSC.matcher(text);
        while (cMatcher.find()) {
            String val = cMatcher.group(1);
            int start = cMatcher.start(1);
            entities.add(new PIIEntity(
                "ifsc-context-" + start, "IFSC", val,
                start, start + val.length(), 0.96,
                "Contextual Indian IFSC Code"));
        }

        // Standalone match
        Matcher sMatcher = STANDALONE_IFSC.matcher(text);
        while (sMatcher.find()) {
            String val = sMatcher.group();
            boolean alreadyAdded = false;
            for (PIIEntity existing : entities) {
                if (sMatcher.start() >= existing.getStart() && sMatcher.end() <= existing.getEnd()) {
                    alreadyAdded = true;
                    break;
                }
            }
            if (!alreadyAdded) {
                entities.add(new PIIEntity(
                    "ifsc-" + sMatcher.start(), "IFSC", val,
                    sMatcher.start(), sMatcher.end(), 0.88,
                    "Indian Financial System Code (IFSC)"));
            }
        }

        return entities;
    }
}
