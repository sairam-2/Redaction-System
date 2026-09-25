package com.redaction.model;

/**
 * Enumeration of all supported PII categories with metadata.
 */
public enum PIICategory {
    NAME("Person Name", "HIGH", "#3b82f6", "Full names and honorific titles"),
    PHONE("Phone Number", "HIGH", "#10b981", "Telephone and mobile numbers"),
    EMAIL("Email Address", "HIGH", "#8b5cf6", "RFC 5322 email addresses"),
    AADHAR("Aadhaar Number", "CRITICAL", "#f43f5e", "12-digit Indian Aadhaar ID"),
    PAN("PAN Number", "CRITICAL", "#e11d48", "Indian PAN card number"),
    SSN("Social Security / Tax ID", "CRITICAL", "#ef4444", "US Social Security Number"),
    ADDRESS("Physical Address", "MEDIUM", "#f59e0b", "Street and home addresses"),
    DOB("Date of Birth", "HIGH", "#6366f1", "Birth dates"),
    BANK_ACCOUNT("Bank Account Number", "CRITICAL", "#06b6d4", "Bank account and IBAN numbers"),
    IFSC("IFSC Code", "MEDIUM", "#0891b2", "Indian bank IFSC codes"),
    CREDIT_CARD("Credit / Debit Card", "CRITICAL", "#ec4899", "13-19 digit card numbers"),
    PASSPORT("Passport Number", "CRITICAL", "#84cc16", "International passport numbers"),
    DRIVING_LICENCE("Driving Licence", "HIGH", "#65a30d", "Driving licence numbers"),
    GOVT_ID("Government ID", "HIGH", "#84cc16", "General government ID numbers"),
    IP_ADDRESS("IP Address", "MEDIUM", "#14b8a6", "IPv4 and IPv6 addresses"),
    URL("URL", "LOW", "#0ea5e9", "Web URLs"),
    PINCODE("Postal / Pincode", "LOW", "#d97706", "Postal or ZIP codes"),
    EMERGENCY_CONTACT("Emergency Contact", "HIGH", "#f97316", "Emergency contact numbers"),
    CUSTOM("Custom", "MEDIUM", "#a855f7", "User-defined custom patterns");

    private final String displayName;
    private final String riskLevel;
    private final String color;
    private final String description;

    PIICategory(String displayName, String riskLevel, String color, String description) {
        this.displayName = displayName;
        this.riskLevel = riskLevel;
        this.color = color;
        this.description = description;
    }

    public String getDisplayName() { return displayName; }
    public String getRiskLevel() { return riskLevel; }
    public String getColor() { return color; }
    public String getDescription() { return description; }

    public static PIICategory fromString(String name) {
        if (name == null) return CUSTOM;
        try {
            return PIICategory.valueOf(name.toUpperCase());
        } catch (IllegalArgumentException e) {
            return CUSTOM;
        }
    }
}
