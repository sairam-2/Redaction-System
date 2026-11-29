package com.redaction.detector.validators;

public class LuhnValidator {
    public static boolean isValid(String cardNumber) {
        if (cardNumber == null) return false;
        String sanitized = cardNumber.replaceAll("[\\s-]", "");
        if (!sanitized.matches("^\\d{13,19}$")) {
            return false;
        }

        int sum = 0;
        boolean shouldDouble = false;

        for (int i = sanitized.length() - 1; i >= 0; i--) {
            int digit = Character.getNumericValue(sanitized.charAt(i));

            if (shouldDouble) {
                digit *= 2;
                if (digit > 9) {
                    digit -= 9;
                }
            }

            sum += digit;
            shouldDouble = !shouldDouble;
        }

        return sum % 10 == 0;
    }
}
