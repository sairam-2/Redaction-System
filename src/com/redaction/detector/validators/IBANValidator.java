package com.redaction.detector.validators;

import java.math.BigInteger;

public class IBANValidator {
    public static boolean isValid(String iban) {
        if (iban == null) return false;
        String sanitized = iban.replaceAll("[\\s-]", "").toUpperCase();
        if (!sanitized.matches("^[A-Z]{2}\\d{2}[A-Z0-9]{11,30}$")) {
            return false;
        }

        String rearranged = sanitized.substring(4) + sanitized.substring(0, 4);
        StringBuilder expanded = new StringBuilder();

        for (int i = 0; i < rearranged.length(); i++) {
            char ch = rearranged.charAt(i);
            if (Character.isLetter(ch)) {
                expanded.append((int) ch - 55);
            } else {
                expanded.append(ch);
            }
        }

        try {
            BigInteger bigInt = new BigInteger(expanded.toString());
            return bigInt.mod(BigInteger.valueOf(97)).intValue() == 1;
        } catch (Exception e) {
            return false;
        }
    }
}
