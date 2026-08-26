package com.redaction.detector.validators;

public class AadhaarValidator {

    // Verhoeff multiplication table
    private static final int[][] d = {
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
        {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
        {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
        {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
        {4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
        {5, 9, 8, 7, 6, 0, 1, 2, 3, 4},
        {6, 5, 9, 8, 7, 1, 0, 1, 2, 3},
        {7, 6, 5, 9, 8, 2, 1, 0, 1, 2},
        {8, 7, 6, 5, 9, 3, 2, 1, 0, 1},
        {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
    };

    // Verhoeff permutation table
    private static final int[][] p = {
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
        {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
        {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
        {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
        {9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
        {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
        {2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
        {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}
    };

    public static boolean isValid(String aadhaar) {
        if (aadhaar == null) return false;
        String sanitized = aadhaar.replaceAll("[\\s-]", "");
        if (!sanitized.matches("^\\d{12}$")) {
            return false;
        }

        // Verhoeff checksum validation
        int c = 0;
        int[] myArray = new int[sanitized.length()];
        for (int i = 0; i < sanitized.length(); i++) {
            myArray[i] = Character.getNumericValue(sanitized.charAt(i));
        }

        for (int i = 0; i < myArray.length; i++) {
            c = d[c][p[(i % 8)][myArray[myArray.length - 1 - i]]];
        }

        return c == 0;
    }

    public static boolean isLikelyAadhaar(String aadhaar) {
        if (aadhaar == null) return false;
        String sanitized = aadhaar.replaceAll("[\\s-]", "");
        return sanitized.matches("^\\d{12}$");
    }
}
