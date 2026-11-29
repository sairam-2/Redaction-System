
package com.redaction.model;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class RedactionConfig {
    private List<String> categories;
    private String maskStyle; // "FULL_MASK", "PARTIAL_MASK", "CATEGORY_MASK", "TOKEN", "CUSTOM", legacy: "STARS", "REDACTED", "CATEGORY", "BLACKOUT", "PARTIAL"
    private List<String> customKeywords;
    private List<String> customRegexPatterns;
    private List<String> whitelistTerms;
    private String sensitivity;
    private String customMaskChar;

    public RedactionConfig() {
        this.categories = new ArrayList<>(Arrays.asList(
            "NAME", "PHONE", "AADHAR", "EMAIL", "ADDRESS", "SSN",
            "BANK_ACCOUNT", "CREDIT_CARD", "DOB", "IP_ADDRESS", "GOVT_ID",
            "PAN", "IFSC", "URL", "CUSTOM"
        ));
        this.maskStyle = "FULL_MASK";
        this.customKeywords = new ArrayList<>();
        this.customRegexPatterns = new ArrayList<>();
        this.whitelistTerms = new ArrayList<>();
        this.sensitivity = "medium";
        this.customMaskChar = "*";
    }

    public List<String> getCategories() { return categories; }
    public void setCategories(List<String> categories) { this.categories = categories; }

    public String getMaskStyle() { return maskStyle; }
    public void setMaskStyle(String maskStyle) { this.maskStyle = maskStyle; }

    public List<String> getCustomKeywords() { return customKeywords; }
    public void setCustomKeywords(List<String> customKeywords) { this.customKeywords = customKeywords; }

    public List<String> getCustomRegexPatterns() { return customRegexPatterns; }
    public void setCustomRegexPatterns(List<String> customRegexPatterns) { this.customRegexPatterns = customRegexPatterns; }

    public List<String> getWhitelistTerms() { return whitelistTerms; }
    public void setWhitelistTerms(List<String> whitelistTerms) { this.whitelistTerms = whitelistTerms; }

    public String getSensitivity() { return sensitivity; }
    public void setSensitivity(String sensitivity) { this.sensitivity = sensitivity; }

    public String getCustomMaskChar() { return customMaskChar; }
    public void setCustomMaskChar(String customMaskChar) { this.customMaskChar = customMaskChar; }
}
