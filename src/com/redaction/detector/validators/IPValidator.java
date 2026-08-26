package com.redaction.detector.validators;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class IPValidator {
    private static final Pattern IPV4_PATTERN = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");

    public static boolean isValid(String ip) {
        Matcher matcher = IPV4_PATTERN.matcher(ip);
        if (matcher.matches()) {
            for (int i = 1; i <= 4; i++) {
                int octet = Integer.parseInt(matcher.group(i));
                if (octet < 0 || octet > 255) return false;
            }
            return true;
        }

        // IPv6 Check
        return ip.contains(":") && ip.split(":").length <= 8;
    }
}
