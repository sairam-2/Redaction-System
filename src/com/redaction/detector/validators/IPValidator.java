package com.redaction.detector.validators;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class IPValidator {
    private static final Pattern IPV4_PATTERN = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final Pattern IPV6_SYNTAX_PATTERN = Pattern.compile("^[0-9a-fA-F:]+$");

    public static boolean isValid(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String trimmed = ip.trim();

        Matcher matcher = IPV4_PATTERN.matcher(trimmed);
        if (matcher.matches()) {
            for (int i = 1; i <= 4; i++) {
                int octet = Integer.parseInt(matcher.group(i));
                if (octet < 0 || octet > 255) return false;
            }
            return true;
        }

        if (trimmed.contains(":") && IPV6_SYNTAX_PATTERN.matcher(trimmed).matches()) {
            try {
                // Bracketed notation ensures InetAddress parses strictly as an IPv6 literal without DNS lookup
                return InetAddress.getByName("[" + trimmed + "]") instanceof Inet6Address;
            } catch (Exception ignored) {
                return false;
            }
        }
        return false;
    }
}
