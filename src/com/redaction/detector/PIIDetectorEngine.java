package com.redaction.detector;

import com.redaction.detector.rules.*;
import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class PIIDetectorEngine {
    private static final Map<String, PIIRule> RULE_REGISTRY = new LinkedHashMap<>();

    static {
        registerRule(new RuleImplementations.EmailRule());
        registerRule(new RuleImplementations.PhoneRule());
        registerRule(new RuleImplementations.AadhaarRule());
        registerRule(new RuleImplementations.CreditCardRule());
        registerRule(new RuleImplementations.SSNRule());
        registerRule(new RuleImplementations.BankAccountRule());
        registerRule(new RuleImplementations.IPRule());
        registerRule(new RuleImplementations.DOBRule());
        registerRule(new RuleImplementations.GovtIDRule());
        registerRule(new RuleImplementations.AddressRule());
        registerRule(new RuleImplementations.NameRule());
        // New rules
        registerRule(new PANRule());
        registerRule(new IFSCRule());
        registerRule(new URLRule());
    }

    private static void registerRule(PIIRule rule) {
        RULE_REGISTRY.put(rule.getCategory(), rule);
    }

    public static List<PIIEntity> detect(String text, RedactionConfig config) {
        List<PIIEntity> rawEntities = new ArrayList<>();

        // 1. Run enabled category rules
        for (String category : config.getCategories()) {
            PIIRule rule = RULE_REGISTRY.get(category);
            if (rule != null) {
                try {
                    rawEntities.addAll(rule.detect(text));
                } catch (Exception e) {
                    System.err.println("Error running rule for " + category + ": " + e.getMessage());
                }
            }
        }

        // 2. Custom Keywords
        if (config.getCustomKeywords() != null) {
            for (String kw : config.getCustomKeywords()) {
                String trimmed = kw.trim();
                if (trimmed.isEmpty()) continue;
                Pattern pattern = Pattern.compile("\\b" + Pattern.quote(trimmed) + "\\b", Pattern.CASE_INSENSITIVE);
                Matcher matcher = pattern.matcher(text);
                while (matcher.find()) {
                    rawEntities.add(new PIIEntity(
                        "custom-kw-" + matcher.start(),
                        "CUSTOM",
                        matcher.group(),
                        matcher.start(),
                        matcher.end(),
                        1.0,
                        "Custom Keyword Match: \"" + trimmed + "\""
                    ));
                }
            }
        }

        // 3. Custom Regex Patterns
        if (config.getCustomRegexPatterns() != null) {
            for (String pat : config.getCustomRegexPatterns()) {
                String trimmed = pat.trim();
                if (trimmed.isEmpty()) continue;
                try {
                    Pattern pattern = Pattern.compile(trimmed, Pattern.CASE_INSENSITIVE);
                    Matcher matcher = pattern.matcher(text);
                    while (matcher.find()) {
                        rawEntities.add(new PIIEntity(
                            "custom-regex-" + matcher.start(),
                            "CUSTOM",
                            matcher.group(),
                            matcher.start(),
                            matcher.end(),
                            0.95,
                            "Custom Regex Match: \"" + trimmed + "\""
                        ));
                    }
                } catch (Exception e) {
                    System.err.println("Invalid custom regex pattern: " + trimmed);
                }
            }
        }

        // 4. Filter Whitelisted terms
        if (config.getWhitelistTerms() != null && !config.getWhitelistTerms().isEmpty()) {
            Set<String> whitelist = new HashSet<>();
            for (String t : config.getWhitelistTerms()) {
                whitelist.add(t.trim().toLowerCase());
            }
            rawEntities.removeIf(e -> whitelist.contains(e.getText().trim().toLowerCase()));
        }

        // 5. Resolve Overlaps
        List<PIIEntity> resolved = resolveOverlaps(rawEntities);

        // 6. Sort by start index
        resolved.sort(Comparator.comparingInt(PIIEntity::getStart));
        return resolved;
    }

    private static List<PIIEntity> resolveOverlaps(List<PIIEntity> entities) {
        if (entities.size() <= 1) return entities;

        List<PIIEntity> sorted = new ArrayList<>(entities);
        sorted.sort((a, b) -> {
            if (Double.compare(b.getConfidence(), a.getConfidence()) != 0) {
                return Double.compare(b.getConfidence(), a.getConfidence());
            }
            return Integer.compare(b.getEnd() - b.getStart(), a.getEnd() - a.getStart());
        });

        List<PIIEntity> selected = new ArrayList<>();
        for (PIIEntity candidate : sorted) {
            boolean overlaps = false;
            for (PIIEntity existing : selected) {
                if (candidate.getStart() < existing.getEnd() && candidate.getEnd() > existing.getStart()) {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps) {
                selected.add(candidate);
            }
        }

        return selected;
    }
}
