package com.redaction.util;

import com.redaction.config.AppConfig;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * HTTP security utilities: security headers, strict CORS, bounded request reading,
 * sliding-window per-IP rate limiting, and privacy-safe error responses.
 */
public final class HttpSecurity {

    private static final String CSP_POLICY =
        "default-src 'self'; " +
        "script-src 'self' 'unsafe-inline'; " +
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
        "font-src 'self' https://fonts.gstatic.com; " +
        "img-src 'self' data:; " +
        "connect-src 'self'; " +
        "object-src 'none'; " +
        "base-uri 'self'; " +
        "frame-ancestors 'none'";

    private HttpSecurity() {}

    /**
     * Applies baseline security headers to every HTTP response.
     */
    public static void applySecurityHeaders(HttpExchange exchange, AppConfig config, boolean isApi) {
        Headers headers = exchange.getResponseHeaders();
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        headers.set("Content-Security-Policy", CSP_POLICY);

        if (isApi) {
            headers.set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
            headers.set("Pragma", "no-cache");
        } else {
            headers.set("Cache-Control", "public, max-age=300");
        }

        String proto = exchange.getRequestHeaders().getFirst("X-Forwarded-Proto");
        if (config.isProduction() || "https".equalsIgnoreCase(proto)) {
            headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        }
    }

    /**
     * Applies strict CORS headers only when the request Origin is explicitly permitted.
     * Returns false if the request includes an untrusted Origin on a preflight request.
     */
    public static boolean applyCorsHeaders(HttpExchange exchange, AppConfig config) {
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (origin == null || origin.isBlank()) {
            return true;
        }

        String host = exchange.getRequestHeaders().getFirst("Host");
        boolean isSameHost = host != null && (
            origin.equalsIgnoreCase("https://" + host) ||
            origin.equalsIgnoreCase("http://" + host)
        );

        if (isSameHost || config.getAllowedOrigins().contains(origin)) {
            Headers headers = exchange.getResponseHeaders();
            headers.set("Access-Control-Allow-Origin", origin);
            headers.set("Vary", "Origin");
            headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
            headers.set("Access-Control-Allow-Headers", "Content-Type");
            headers.set("Access-Control-Max-Age", "600");
            return true;
        }
        return false;
    }

    /**
     * Reads request body strictly up to maxBytes, aborting early with 413 if exceeded.
     */
    public static byte[] readBoundedBody(HttpExchange exchange, int maxBytes) throws IOException {
        String contentLengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLengthHeader != null) {
            try {
                long declared = Long.parseLong(contentLengthHeader.trim());
                if (declared < 0) {
                    throw new BadRequestException("Invalid Content-Length header");
                }
                if (declared > maxBytes) {
                    throw new PayloadTooLargeException(
                        "Request payload exceeds maximum allowed size of " + maxBytes + " bytes");
                }
            } catch (NumberFormatException e) {
                throw new BadRequestException("Malformed Content-Length header");
            }
        }

        try (InputStream is = exchange.getRequestBody();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int read;
            while ((read = is.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new PayloadTooLargeException(
                        "Request payload exceeds maximum allowed size of " + maxBytes + " bytes");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    /**
     * Resolves client IP for rate limiting, respecting X-Forwarded-For only when enabled.
     */
    public static String resolveClientIp(HttpExchange exchange, AppConfig config) {
        if (config.isTrustProxyHeaders()) {
            String xff = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                int comma = xff.indexOf(',');
                String first = (comma >= 0 ? xff.substring(0, comma) : xff).trim();
                if (!first.isEmpty() && first.length() <= 64) {
                    return first;
                }
            }
        }
        InetSocketAddress remote = exchange.getRemoteAddress();
        if (remote != null && remote.getAddress() != null) {
            return remote.getAddress().getHostAddress();
        }
        return "unknown";
    }

    public static void sendErrorJson(HttpExchange exchange, int status, String message) throws IOException {
        String body = "{\"success\":false,\"error\":" + JsonUtil.escapeJson(message) + "}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    /**
     * Thread-safe fixed-window rate limiter with bounded memory cleanup.
     */
    public static final class RateLimiter {
        private static final long WINDOW_MS = 60_000L;
        private static final int MAX_TRACKED_IPS = 10_000;

        private final int maxRequestsPerMinute;
        private final ConcurrentHashMap<String, WindowCounter> counters = new ConcurrentHashMap<>();
        private volatile long lastCleanupMs = System.currentTimeMillis();

        public RateLimiter(int maxRequestsPerMinute) {
            this.maxRequestsPerMinute = maxRequestsPerMinute;
        }

        public boolean allow(String clientKey) {
            long now = System.currentTimeMillis();
            if (now - lastCleanupMs > WINDOW_MS || counters.size() > MAX_TRACKED_IPS) {
                cleanup(now);
            }

            WindowCounter counter = counters.compute(clientKey, (k, existing) -> {
                if (existing == null || now - existing.windowStartMs >= WINDOW_MS) {
                    return new WindowCounter(now);
                }
                return existing;
            });

            return counter.count.incrementAndGet() <= maxRequestsPerMinute;
        }

        public long retryAfterSeconds(String clientKey) {
            WindowCounter counter = counters.get(clientKey);
            if (counter == null) return 60;
            long remainingMs = WINDOW_MS - (System.currentTimeMillis() - counter.windowStartMs);
            return Math.max(1L, (remainingMs + 999L) / 1000L);
        }

        private void cleanup(long now) {
            lastCleanupMs = now;
            Iterator<Map.Entry<String, WindowCounter>> it = counters.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, WindowCounter> entry = it.next();
                if (now - entry.getValue().windowStartMs >= WINDOW_MS) {
                    it.remove();
                }
            }
        }

        private static final class WindowCounter {
            final long windowStartMs;
            final AtomicInteger count = new AtomicInteger(0);

            WindowCounter(long windowStartMs) {
                this.windowStartMs = windowStartMs;
            }
        }
    }

    public static class HttpException extends RuntimeException {
        private final int statusCode;

        public HttpException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }

        public int getStatusCode() {
            return statusCode;
        }
    }

    public static final class BadRequestException extends HttpException {
        public BadRequestException(String message) { super(400, message); }
    }

    public static final class MethodNotAllowedException extends HttpException {
        public MethodNotAllowedException(String message) { super(405, message); }
    }

    public static final class PayloadTooLargeException extends HttpException {
        public PayloadTooLargeException(String message) { super(413, message); }
    }

    public static final class UnsupportedMediaTypeException extends HttpException {
        public UnsupportedMediaTypeException(String message) { super(415, message); }
    }
}
