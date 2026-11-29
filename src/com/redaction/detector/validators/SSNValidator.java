package com.redaction.detector.validators;

public class SSNValidator {
    public static boolean isValid(String ssn) {
        if (ssn == null) return false;
        String digits = ssn.replaceAll("\\D", "");
        if (digits.length() != 9) return false;

        int area = Integer.parseInt(digits.substring(0, 3));
        int group = Integer.parseInt(digits.substring(3, 5));
        int serial = Integer.parseInt(digits.substring(5, 9));

        if (area == 0 || area == 666 || area >= 900) return false;
        if (group == 0 || serial == 0) return false;

        return true;
    }
}
