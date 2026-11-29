package com.redaction.config;

import java.util.*;

/**
 * Centralized application configuration loaded from environment variables
 * with strict validation and safe production defaults.
 */
public final class AppConfig {

    private final String host;
    private final int port;
    private final String environment;
    private final Set<String> allowedOrigins;
    private final int maxTextBodyBytes;
    private final int maxUploadBytes;
    private final int maxExportBytes;
    private final int maxDocxUncompressedBytes;
    private final int maxDocxEntries;
    private final int rateLimitPerMinute;
    private final int requestTimeoutSeconds;
    private final int maxConcurrentRequests;
    private final int shutdownDelaySeconds;
    private final boolean trustProxyHeaders;

    private AppConfig(Builder b) {
        this.host = b.host;
        this.port = b.port;
        this.environment = b.environment;
        this.allowedOrigins = Collections.unmodifiableSet(new LinkedHashSet<>(b.allowedOrigins));
        this.maxTextBodyBytes = b.maxTextBodyBytes;
        this.maxUploadBytes = b.maxUploadBytes;
        this.maxExportBytes = b.maxExportBytes;
        this.maxDocxUncompressedBytes = b.maxDocxUncompressedBytes;
        this.maxDocxEntries = b.maxDocxEntries;
        this.rateLimitPerMinute = b.rateLimitPerMinute;
        this.requestTimeoutSeconds = b.requestTimeoutSeconds;
        this.maxConcurrentRequests = b.maxConcurrentRequests;
        this.shutdownDelaySeconds = b.shutdownDelaySeconds;
        this.trustProxyHeaders = b.trustProxyHeaders;
    }

    public static AppConfig fromEnvironment() {
        Builder b = new Builder();
        b.host = getEnvString("HOST", "0.0.0.0");
        b.port = getEnvInt("PORT", 8080, 1, 65535);
        b.environment = getEnvString("APP_ENV", "production").toLowerCase(Locale.ROOT);
        b.allowedOrigins = parseOrigins(getEnvString("ALLOWED_ORIGINS", ""));
        b.maxTextBodyBytes = getEnvInt("MAX_TEXT_BODY_BYTES", 1_048_576, 1024, 20_971_520);
        b.maxUploadBytes = getEnvInt("MAX_UPLOAD_BYTES", 5_242_880, 1024, 52_428_800);
        b.maxExportBytes = getEnvInt("MAX_EXPORT_BYTES", 2_097_152, 1024, 20_971_520);
        b.maxDocxUncompressedBytes = getEnvInt("MAX_DOCX_UNCOMPRESSED_BYTES", 10_485_760, 65_536, 52_428_800);
        b.maxDocxEntries = getEnvInt("MAX_DOCX_ENTRIES", 500, 10, 5000);
        b.rateLimitPerMinute = getEnvInt("RATE_LIMIT_PER_MINUTE", 120, 1, 100_000);
        b.requestTimeoutSeconds = getEnvInt("REQUEST_TIMEOUT_SECONDS", 30, 5, 300);
        b.maxConcurrentRequests = getEnvInt("MAX_CONCURRENT_REQUESTS", 64, 1, 1024);
        b.shutdownDelaySeconds = getEnvInt("SHUTDOWN_DELAY_SECONDS", 5, 0, 60);
        b.trustProxyHeaders = getEnvBool("TRUST_PROXY_HEADERS", true);
        return new AppConfig(b);
    }

    private static String getEnvString(String key, String defaultVal) {
        String val = System.getenv(key);
        if (val == null || val.trim().isEmpty()) {
            return defaultVal;
        }
        return val.trim();
    }

    private static int getEnvInt(String key, int defaultVal, int min, int max) {
        String raw = System.getenv(key);
        if (raw == null || raw.trim().isEmpty()) {
            return defaultVal;
        }
        try {
            int parsed = Integer.parseInt(raw.trim());
            if (parsed < min || parsed > max) {
                throw new IllegalArgumentException(
                    "Environment variable " + key + " out of range [" + min + ", " + max + "]");
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for environment variable " + key);
        }
    }

    private static boolean getEnvBool(String key, boolean defaultVal) {
        String raw = System.getenv(key);
        if (raw == null || raw.trim().isEmpty()) {
            return defaultVal;
        }
        return Boolean.parseBoolean(raw.trim());
    }

    private static Set<String> parseOrigins(String raw) {
        Set<String> origins = new LinkedHashSet<>();
        if (raw == null || raw.isBlank()) {
            return origins;
        }
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty() && !"*".equals(trimmed)) {
                origins.add(trimmed);
            }
        }
        return origins;
    }

    public String getHost() { return host; }
    public int getPort() { return port; }
    public String getEnvironment() { return environment; }
    public Set<String> getAllowedOrigins() { return allowedOrigins; }
    public int getMaxTextBodyBytes() { return maxTextBodyBytes; }
    public int getMaxUploadBytes() { return maxUploadBytes; }
    public int getMaxExportBytes() { return maxExportBytes; }
    public int getMaxDocxUncompressedBytes() { return maxDocxUncompressedBytes; }
    public int getMaxDocxEntries() { return maxDocxEntries; }
    public int getRateLimitPerMinute() { return rateLimitPerMinute; }
    public int getRequestTimeoutSeconds() { return requestTimeoutSeconds; }
    public int getMaxConcurrentRequests() { return maxConcurrentRequests; }
    public int getShutdownDelaySeconds() { return shutdownDelaySeconds; }
    public boolean isTrustProxyHeaders() { return trustProxyHeaders; }
    public boolean isProduction() { return "production".equals(environment); }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String host = "0.0.0.0";
        private int port = 8080;
        private String environment = "production";
        private Set<String> allowedOrigins = Set.of();
        private int maxTextBodyBytes = 1_048_576;
        private int maxUploadBytes = 5_242_880;
        private int maxExportBytes = 2_097_152;
        private int maxDocxUncompressedBytes = 10_485_760;
        private int maxDocxEntries = 500;
        private int rateLimitPerMinute = 120;
        private int requestTimeoutSeconds = 30;
        private int maxConcurrentRequests = 64;
        private int shutdownDelaySeconds = 5;
        private boolean trustProxyHeaders = true;

        public Builder host(String host) { this.host = host; return this; }
        public Builder port(int port) { this.port = port; return this; }
        public Builder environment(String environment) { this.environment = environment; return this; }
        public Builder allowedOrigins(Set<String> allowedOrigins) { this.allowedOrigins = allowedOrigins; return this; }
        public Builder maxTextBodyBytes(int maxTextBodyBytes) { this.maxTextBodyBytes = maxTextBodyBytes; return this; }
        public Builder maxUploadBytes(int maxUploadBytes) { this.maxUploadBytes = maxUploadBytes; return this; }
        public Builder maxExportBytes(int maxExportBytes) { this.maxExportBytes = maxExportBytes; return this; }
        public Builder maxDocxUncompressedBytes(int v) { this.maxDocxUncompressedBytes = v; return this; }
        public Builder maxDocxEntries(int v) { this.maxDocxEntries = v; return this; }
        public Builder rateLimitPerMinute(int v) { this.rateLimitPerMinute = v; return this; }
        public Builder requestTimeoutSeconds(int v) { this.requestTimeoutSeconds = v; return this; }
        public Builder maxConcurrentRequests(int v) { this.maxConcurrentRequests = v; return this; }
        public Builder shutdownDelaySeconds(int v) { this.shutdownDelaySeconds = v; return this; }
        public Builder trustProxyHeaders(boolean v) { this.trustProxyHeaders = v; return this; }

        public AppConfig build() {
            return new AppConfig(this);
        }
    }
}
