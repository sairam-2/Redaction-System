package com.redaction;

import com.redaction.config.AppConfig;
import com.redaction.detector.PIIDetectorEngine;
import com.redaction.exporter.PdfExporter;
import com.redaction.model.*;
import com.redaction.parser.DocumentParser;
import com.redaction.redactor.RedactionService;
import com.redaction.service.FormProtectionService;
import com.redaction.service.RiskAnalyzer;
import com.redaction.util.HttpSecurity;
import com.redaction.util.HttpSecurity.*;
import com.redaction.util.JsonUtil;
import com.redaction.util.PrivacyLogger;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {

    private static final long START_TIME_MS = System.currentTimeMillis();

    public static void main(String[] args) throws IOException {
        AppConfig config = AppConfig.fromEnvironment();
        ManagedServer managed = startServer(config);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            PrivacyLogger.logInfo("Shutdown signal received; draining active requests...");
            managed.stop();
            PrivacyLogger.logInfo("Server stopped cleanly.");
        }, "shutdown-hook"));

        System.out.println("============================================================");
        System.out.println("  SS PII Data Protection Platform (Java 21)");
        System.out.println("  Environment: " + config.getEnvironment());
        System.out.println("  Listening on: http://" + config.getHost() + ":" + managed.getPort());
        System.out.println("  Health Check: /health");
        System.out.println("  Storage Mode: In-Memory Ephemeral (No Persistent Storage)");
        System.out.println("============================================================");
    }

    public static ManagedServer startServer(AppConfig config) throws IOException {
        configureHttpTimeouts(config.getRequestTimeoutSeconds());

        HttpServer server = HttpServer.create(new InetSocketAddress(config.getHost(), config.getPort()), 128);
        ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(executor);

        RateLimiter rateLimiter = new RateLimiter(config.getRateLimitPerMinute());
        Semaphore concurrencyLimit = new Semaphore(config.getMaxConcurrentRequests());
        AtomicBoolean shuttingDown = new AtomicBoolean(false);

        // Static files
        server.createContext("/", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            false, Set.of("GET", "HEAD"), new StaticFileHandler()));

        // Core API endpoints
        server.createContext("/api/config/categories", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("GET"), new CategoriesConfigHandler()));
        server.createContext("/api/redact/text", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new RedactTextHandler(config)));
        server.createContext("/api/redact/file", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new RedactFileHandler(config)));
        server.createContext("/api/redact/export", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new ExportFileHandler(config)));

        // Extended API endpoints
        server.createContext("/api/dashboard/stats", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("GET"), new DashboardStatsHandler()));
        server.createContext("/api/scan/history", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("GET"), new ScanHistoryHandler()));
        server.createContext("/api/form/protect", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new FormProtectHandler(config)));
        server.createContext("/api/form/submit", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new FormSubmitHandler(config)));
        server.createContext("/api/webform/protect", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new WebFormProtectHandler(config)));
        server.createContext("/api/risk/analyze", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new RiskAnalyzeHandler(config)));
        server.createContext("/api/report/generate", wrap(config, rateLimiter, concurrencyLimit, shuttingDown,
            true, Set.of("POST"), new ReportGenerateHandler(config)));

        // Health endpoint (exempt from rate limiting)
        server.createContext("/health", exchange -> {
            HttpSecurity.applySecurityHeaders(exchange, config, true);
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod()) &&
                !"HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
                HttpSecurity.sendErrorJson(exchange, 405, "Method Not Allowed");
                return;
            }
            if (shuttingDown.get()) {
                HttpSecurity.sendErrorJson(exchange, 503, "Server is shutting down");
                return;
            }
            Map<String, Object> health = new LinkedHashMap<>();
            health.put("status", "ok");
            health.put("system", "SS PII Redaction System (Java 21)");
            health.put("environment", config.getEnvironment());
            health.put("mode", "In-Memory Ephemeral");
            health.put("uptimeMs", System.currentTimeMillis() - START_TIME_MS);
            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(health));
        });

        server.start();
        return new ManagedServer(server, executor, shuttingDown, config.getShutdownDelaySeconds());
    }

    private static void configureHttpTimeouts(int timeoutSeconds) {
        String val = Integer.toString(timeoutSeconds);
        System.setProperty("sun.net.httpserver.maxReqTime", val);
        System.setProperty("sun.net.httpserver.maxRspTime", val);
        System.setProperty("sun.net.httpserver.idleInterval", "30");
    }

    private static HttpHandler wrap(
        AppConfig config,
        RateLimiter rateLimiter,
        Semaphore concurrencyLimit,
        AtomicBoolean shuttingDown,
        boolean isApi,
        Set<String> allowedMethods,
        HttpHandler delegate
    ) {
        return exchange -> {
            long start = System.currentTimeMillis();
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().getPath();
            int status = 500;

            try {
                HttpSecurity.applySecurityHeaders(exchange, config, isApi);

                boolean corsAllowed = HttpSecurity.applyCorsHeaders(exchange, config);
                if ("OPTIONS".equalsIgnoreCase(method)) {
                    status = corsAllowed ? 204 : 403;
                    exchange.sendResponseHeaders(status, -1);
                    return;
                }

                if (shuttingDown.get()) {
                    status = 503;
                    HttpSecurity.sendErrorJson(exchange, status, "Server is shutting down");
                    return;
                }

                if (method == null || !allowedMethods.contains(method.toUpperCase(Locale.ROOT))) {
                    status = 405;
                    exchange.getResponseHeaders().set("Allow", String.join(", ", allowedMethods));
                    HttpSecurity.sendErrorJson(exchange, status, "Method Not Allowed");
                    return;
                }

                if (isApi) {
                    String clientIp = HttpSecurity.resolveClientIp(exchange, config);
                    if (!rateLimiter.allow(clientIp)) {
                        status = 429;
                        exchange.getResponseHeaders().set("Retry-After",
                            Long.toString(rateLimiter.retryAfterSeconds(clientIp)));
                        HttpSecurity.sendErrorJson(exchange, status, "Too many requests. Please slow down.");
                        return;
                    }
                }

                if (!concurrencyLimit.tryAcquire()) {
                    status = 503;
                    HttpSecurity.sendErrorJson(exchange, status, "Server busy. Please retry shortly.");
                    return;
                }

                try {
                    delegate.handle(exchange);
                    status = exchange.getResponseCode() > 0 ? exchange.getResponseCode() : 200;
                } finally {
                    concurrencyLimit.release();
                }
            } catch (HttpException e) {
                status = e.getStatusCode();
                HttpSecurity.sendErrorJson(exchange, status, e.getMessage());
            } catch (DocumentParser.DocumentParseException e) {
                status = 400;
                HttpSecurity.sendErrorJson(exchange, status, e.getMessage());
            } catch (IllegalArgumentException e) {
                status = 400;
                HttpSecurity.sendErrorJson(exchange, status, e.getMessage());
            } catch (Throwable t) {
                status = 500;
                PrivacyLogger.logWarning("HttpHandler", "INTERNAL_ERROR_" + t.getClass().getSimpleName());
                if (exchange.getResponseCode() == -1) {
                    HttpSecurity.sendErrorJson(exchange, status, "Internal server error");
                }
            } finally {
                PrivacyLogger.logRequest(method, path, status, System.currentTimeMillis() - start);
                exchange.close();
            }
        };
    }

    // ───────────────────────────────────────────────────────
    //  Static Web Files Handler (Filesystem + Classpath JAR)
    // ───────────────────────────────────────────────────────
    static class StaticFileHandler implements HttpHandler {
        private static final Path STATIC_ROOT = Paths.get("static").toAbsolutePath().normalize();

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String rawPath = exchange.getRequestURI().getPath();
            if (rawPath == null || rawPath.isEmpty()) {
                rawPath = "/";
            }

            // Never serve HTML fallback for missing API routes
            if (rawPath.startsWith("/api/") || rawPath.equals("/api")) {
                HttpSecurity.sendErrorJson(exchange, 404, "Endpoint not found");
                return;
            }

            if (rawPath.contains("..") || rawPath.contains("\\") || rawPath.indexOf('\0') >= 0) {
                HttpSecurity.sendErrorJson(exchange, 403, "Forbidden path");
                return;
            }

            String cleanPath = rawPath;
            while (cleanPath.startsWith("/")) {
                cleanPath = cleanPath.substring(1);
            }
            if (cleanPath.isEmpty()) {
                cleanPath = "index.html";
            }

            byte[] bytes = readStaticAsset(cleanPath);
            String servedPath = cleanPath;

            if (bytes == null && !cleanPath.contains(".")) {
                // SPA fallback only for extensionless navigation paths
                bytes = readStaticAsset("index.html");
                servedPath = "index.html";
            }

            if (bytes == null) {
                HttpSecurity.sendErrorJson(exchange, 404, "File Not Found");
                return;
            }

            exchange.getResponseHeaders().set("Content-Type", getMimeType(servedPath));
            if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(200, -1);
            } else {
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            }
        }

        private byte[] readStaticAsset(String relativePath) throws IOException {
            Path resolved = STATIC_ROOT.resolve(relativePath).normalize();
            if (!resolved.startsWith(STATIC_ROOT)) {
                throw new BadRequestException("Invalid asset path");
            }
            if (Files.isRegularFile(resolved)) {
                return Files.readAllBytes(resolved);
            }
            // Fallback to classpath resource inside production JAR
            String resourcePath = "/static/" + relativePath;
            try (InputStream is = Main.class.getResourceAsStream(resourcePath)) {
                if (is != null) {
                    return is.readAllBytes();
                }
            }
            return null;
        }

        private String getMimeType(String file) {
            if (file.endsWith(".html")) return "text/html; charset=UTF-8";
            if (file.endsWith(".css")) return "text/css; charset=UTF-8";
            if (file.endsWith(".js")) return "application/javascript; charset=UTF-8";
            if (file.endsWith(".json")) return "application/json; charset=UTF-8";
            if (file.endsWith(".svg")) return "image/svg+xml";
            if (file.endsWith(".png")) return "image/png";
            if (file.endsWith(".ico")) return "image/x-icon";
            return "text/plain; charset=UTF-8";
        }
    }

    // ───────────────────────────────────────────────────────
    //  Redact Text Endpoint
    // ───────────────────────────────────────────────────────
    static class RedactTextHandler implements HttpHandler {
        private final AppConfig config;

        RedactTextHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxTextBodyBytes());
            String text = JsonUtil.getString(body, "text");
            if (text == null || text.trim().isEmpty()) {
                throw new BadRequestException("Field 'text' is required and must not be empty.");
            }
            RedactionConfig redactionConfig = JsonUtil.parseConfig(JsonUtil.getObject(body, "config"));

            RedactionResult result = RedactionService.processAndRecord(text, redactionConfig, "text");
            Map<String, Object> riskAnalysis = RiskAnalyzer.analyze(result.getDetectedEntities());

            String responseJson = JsonUtil.toJson(result);
            String riskJson = JsonUtil.mapToJson(riskAnalysis);
            sendJsonResponse(exchange, 200,
                "{\"success\":true,\"data\":" + responseJson + ",\"risk\":" + riskJson + "}");
        }
    }

    // ───────────────────────────────────────────────────────
    //  Redact File Upload Handler
    // ───────────────────────────────────────────────────────
    static class RedactFileHandler implements HttpHandler {
        private static final Pattern BOUNDARY_PATTERN =
            Pattern.compile("boundary=(?:\"([^\"]+)\"|([^;\\s]+))", Pattern.CASE_INSENSITIVE);
        private static final Pattern FILENAME_PATTERN =
            Pattern.compile("filename=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
        private static final Pattern FIELD_NAME_PATTERN =
            Pattern.compile("\\bname=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);

        private final AppConfig config;

        RedactFileHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String contentTypeHeader = exchange.getRequestHeaders().getFirst("Content-Type");
            if (contentTypeHeader == null || !contentTypeHeader.toLowerCase(Locale.ROOT).contains("multipart/form-data")) {
                throw new UnsupportedMediaTypeException("Content-Type must be multipart/form-data");
            }

            Matcher boundaryMatcher = BOUNDARY_PATTERN.matcher(contentTypeHeader);
            if (!boundaryMatcher.find()) {
                throw new BadRequestException("Missing multipart boundary parameter.");
            }
            String boundary = boundaryMatcher.group(1) != null ? boundaryMatcher.group(1) : boundaryMatcher.group(2);
            if (boundary == null || boundary.isBlank() || boundary.length() > 128) {
                throw new BadRequestException("Invalid multipart boundary.");
            }

            byte[] rawBytes = HttpSecurity.readBoundedBody(exchange, config.getMaxUploadBytes());
            if (rawBytes.length == 0) {
                throw new BadRequestException("Empty upload request.");
            }

            ParsedMultipart parsed = parseMultipart(rawBytes, boundary);
            if (parsed.fileBytes == null || parsed.fileBytes.length == 0) {
                throw new BadRequestException("Uploaded file part is missing or empty.");
            }

            String safeFilename = sanitizeFilename(parsed.filename);
            RedactionConfig redactionConfig = parsed.configJson != null
                ? JsonUtil.parseConfig(JsonUtil.parseObjectStrict(parsed.configJson))
                : new RedactionConfig();

            String textContent = DocumentParser.extractText(
                parsed.fileBytes,
                safeFilename,
                config.getMaxDocxUncompressedBytes(),
                config.getMaxDocxEntries()
            );

            RedactionResult result = RedactionService.processAndRecord(textContent, redactionConfig, "file");
            Map<String, Object> riskAnalysis = RiskAnalyzer.analyze(result.getDetectedEntities());

            String responseJson = JsonUtil.toJson(result);
            String riskJson = JsonUtil.mapToJson(riskAnalysis);
            sendJsonResponse(exchange, 200,
                "{\"success\":true,\"filename\":" + JsonUtil.escapeJson(safeFilename) +
                ",\"data\":" + responseJson + ",\"risk\":" + riskJson + "}");
        }

        private ParsedMultipart parseMultipart(byte[] rawBytes, String boundary) {
            byte[] delimiter = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
            byte[] headerSep = "\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

            ParsedMultipart result = new ParsedMultipart();
            int pos = indexOfBytes(rawBytes, delimiter, 0);
            if (pos < 0) {
                throw new BadRequestException("Malformed multipart body: boundary not found.");
            }

            int partCount = 0;
            while (pos >= 0) {
                partCount++;
                if (partCount > 20) {
                    throw new BadRequestException("Too many multipart parts.");
                }

                int afterBoundary = pos + delimiter.length;
                // Check closing "--"
                if (afterBoundary + 1 < rawBytes.length &&
                    rawBytes[afterBoundary] == '-' && rawBytes[afterBoundary + 1] == '-') {
                    break;
                }

                // Skip CRLF after boundary
                if (afterBoundary + 1 < rawBytes.length &&
                    rawBytes[afterBoundary] == '\r' && rawBytes[afterBoundary + 1] == '\n') {
                    afterBoundary += 2;
                }

                int headersEnd = indexOfBytes(rawBytes, headerSep, afterBoundary);
                if (headersEnd < 0) {
                    break;
                }

                String headersStr = new String(rawBytes, afterBoundary, headersEnd - afterBoundary, StandardCharsets.UTF_8);
                int dataStart = headersEnd + headerSep.length;
                int nextBoundary = indexOfBytes(rawBytes, delimiter, dataStart);
                if (nextBoundary < 0) {
                    throw new BadRequestException("Malformed multipart body: missing closing boundary.");
                }

                // Trim trailing \r\n before next boundary
                int dataEnd = nextBoundary;
                if (dataEnd >= dataStart + 2 && rawBytes[dataEnd - 2] == '\r' && rawBytes[dataEnd - 1] == '\n') {
                    dataEnd -= 2;
                }

                Matcher fnMatcher = FILENAME_PATTERN.matcher(headersStr);
                Matcher nameMatcher = FIELD_NAME_PATTERN.matcher(headersStr);
                String fieldName = nameMatcher.find() ? nameMatcher.group(1) : "";

                if (fnMatcher.find()) {
                    result.filename = fnMatcher.group(1);
                    result.fileBytes = Arrays.copyOfRange(rawBytes, dataStart, dataEnd);
                } else if ("config".equals(fieldName)) {
                    result.configJson = new String(rawBytes, dataStart, dataEnd - dataStart, StandardCharsets.UTF_8).trim();
                }

                pos = nextBoundary;
            }
            return result;
        }

        private String sanitizeFilename(String raw) {
            if (raw == null || raw.isBlank()) {
                throw new BadRequestException("Filename is required.");
            }
            String normalized = raw.replace('\\', '/');
            int slash = normalized.lastIndexOf('/');
            String base = slash >= 0 ? normalized.substring(slash + 1) : normalized;
            base = base.replaceAll("[\\p{Cntrl}]", "").trim();
            if (base.isEmpty() || base.equals(".") || base.equals("..") || base.length() > 255) {
                throw new BadRequestException("Invalid filename.");
            }
            return base;
        }

        private int indexOfBytes(byte[] outer, byte[] target, int fromIndex) {
            for (int i = fromIndex; i <= outer.length - target.length; i++) {
                boolean found = true;
                for (int j = 0; j < target.length; j++) {
                    if (outer[i + j] != target[j]) {
                        found = false;
                        break;
                    }
                }
                if (found) return i;
            }
            return -1;
        }

        private static final class ParsedMultipart {
            String filename;
            byte[] fileBytes;
            String configJson;
        }
    }

    // ───────────────────────────────────────────────────────
    //  Export Redacted Document Handler
    // ───────────────────────────────────────────────────────
    static class ExportFileHandler implements HttpHandler {
        private final AppConfig config;

        ExportFileHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxExportBytes());
            String redactedText = JsonUtil.getString(body, "redactedText");
            if (redactedText == null) {
                throw new BadRequestException("Field 'redactedText' is required.");
            }
            String format = JsonUtil.getString(body, "targetFormat");
            if (format == null || format.isBlank()) {
                format = "txt";
            }

            byte[] bytes;
            String contentType;
            String fname;

            switch (format.trim().toLowerCase(Locale.ROOT)) {
                case "pdf" -> {
                    contentType = "application/pdf";
                    fname = "redacted_document.pdf";
                    bytes = PdfExporter.generatePdf(redactedText);
                }
                case "json" -> {
                    contentType = "application/json; charset=UTF-8";
                    fname = "redacted_document.json";
                    bytes = ("{\n  \"redactedContent\": " + JsonUtil.escapeJson(redactedText) + "\n}")
                        .getBytes(StandardCharsets.UTF_8);
                }
                case "txt" -> {
                    contentType = "text/plain; charset=UTF-8";
                    fname = "redacted_document.txt";
                    bytes = redactedText.getBytes(StandardCharsets.UTF_8);
                }
                default -> throw new BadRequestException("Unsupported export format. Allowed: txt, json, pdf");
            }

            exchange.getResponseHeaders().set("Content-Type", contentType);
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + fname + "\"");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        }
    }

    // ───────────────────────────────────────────────────────
    //  PII Categories Config Handler
    // ───────────────────────────────────────────────────────
    static class CategoriesConfigHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            List<Map<String, Object>> list = new ArrayList<>();
            for (PIICategory cat : PIICategory.values()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", cat.name());
                item.put("label", cat.getDisplayName());
                item.put("description", cat.getDescription());
                item.put("color", cat.getColor());
                item.put("risk", cat.getRiskLevel());
                list.add(item);
            }
            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(Map.of("categories", list)));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Dashboard Stats Handler
    // ───────────────────────────────────────────────────────
    static class DashboardStatsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> stats = ScanHistory.getDashboardStats();
            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(stats));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Scan History Handler
    // ───────────────────────────────────────────────────────
    static class ScanHistoryHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            List<ScanHistory.ScanRecord> records = ScanHistory.getHistory();
            List<Map<String, Object>> serialized = new ArrayList<>(records.size());
            for (ScanHistory.ScanRecord r : records) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("scanId", r.scanId);
                item.put("timestamp", r.timestamp);
                item.put("scanType", r.scanType);
                item.put("piiDetected", r.piiDetected);
                item.put("piiRedacted", r.piiRedacted);
                item.put("riskLevel", r.riskLevel);
                item.put("status", r.status);
                item.put("processingTimeMs", r.processingTimeMs);
                item.put("categoryBreakdown", new LinkedHashMap<>(r.categoryBreakdown));
                serialized.add(item);
            }
            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(Map.of("history", serialized)));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Form Protection Handler (Scan & Protect)
    // ───────────────────────────────────────────────────────
    static class FormProtectHandler implements HttpHandler {
        private final AppConfig config;

        FormProtectHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxTextBodyBytes());

            SecureForm form = new SecureForm();
            form.setFullName(JsonUtil.getString(body, "fullName"));
            form.setDateOfBirth(JsonUtil.getString(body, "dateOfBirth"));
            form.setGender(JsonUtil.getString(body, "gender"));
            form.setPhone(JsonUtil.getString(body, "phone"));
            form.setAlternatePhone(JsonUtil.getString(body, "alternatePhone"));
            form.setEmail(JsonUtil.getString(body, "email"));
            form.setAddress(JsonUtil.getString(body, "address"));
            form.setCity(JsonUtil.getString(body, "city"));
            form.setState(JsonUtil.getString(body, "state"));
            form.setPincode(JsonUtil.getString(body, "pincode"));
            form.setAadhaarNumber(JsonUtil.getString(body, "aadhaarNumber"));
            form.setPanNumber(JsonUtil.getString(body, "panNumber"));
            form.setBankAccountNumber(JsonUtil.getString(body, "bankAccountNumber"));
            form.setIfscCode(JsonUtil.getString(body, "ifscCode"));
            form.setEmergencyContact(JsonUtil.getString(body, "emergencyContact"));
            form.setResumeText(JsonUtil.getString(body, "resumeText"));

            if (form.toFieldMap().isEmpty()) {
                throw new BadRequestException("At least one form field must be provided.");
            }

            RedactionConfig redactionConfig = JsonUtil.parseConfig(JsonUtil.getObject(body, "config"));
            ProtectedForm protectedForm = FormProtectionService.protect(form, redactionConfig);

            sendJsonResponse(exchange, 200, "{\"success\":true,\"data\":" + buildProtectedFormJson(protectedForm) + "}");
            PrivacyLogger.logScan("FORM_PROTECT", protectedForm.getScanId(),
                protectedForm.getTotalPIIDetected(), protectedForm.getProtectionStatus());
        }
    }

    // ───────────────────────────────────────────────────────
    //  Protected Form Submit Handler
    // ───────────────────────────────────────────────────────
    static class FormSubmitHandler implements HttpHandler {
        private final AppConfig config;

        FormSubmitHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxTextBodyBytes());
            Map<String, Object> rawFields = JsonUtil.getObject(body, "protectedFields");
            if (rawFields == null || rawFields.isEmpty()) {
                throw new BadRequestException("Field 'protectedFields' is required.");
            }

            Map<String, String> protectedFields = new LinkedHashMap<>();
            for (Map.Entry<String, Object> entry : rawFields.entrySet()) {
                if (entry.getValue() instanceof String s) {
                    protectedFields.put(entry.getKey(), s);
                }
            }

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("success", true);
            result.put("message", "Protected data submitted successfully");
            result.put("submittedFields", protectedFields);
            result.put("originalPIIStored", false);
            result.put("submissionMode", "PROTECTED_DATA_ONLY");
            result.put("timestamp", System.currentTimeMillis());

            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(result));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Web Form Protection Handler (Demo)
    // ───────────────────────────────────────────────────────
    static class WebFormProtectHandler implements HttpHandler {
        private final AppConfig config;

        WebFormProtectHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxTextBodyBytes());
            Map<String, Object> fields = JsonUtil.getObject(body, "fields");
            if (fields == null || fields.isEmpty()) {
                throw new BadRequestException("Field 'fields' is required.");
            }
            RedactionConfig redactionConfig = JsonUtil.parseConfig(JsonUtil.getObject(body, "config"));

            SecureForm form = new SecureForm();
            form.setFullName(JsonUtil.getString(fields, "name"));
            form.setEmail(JsonUtil.getString(fields, "email"));
            form.setPhone(JsonUtil.getString(fields, "phone"));
            form.setAddress(JsonUtil.getString(fields, "address"));
            form.setCity(JsonUtil.getString(fields, "city"));
            form.setAadhaarNumber(JsonUtil.getString(fields, "aadhaar"));
            form.setPanNumber(JsonUtil.getString(fields, "pan"));
            form.setDateOfBirth(JsonUtil.getString(fields, "dob"));
            form.setBankAccountNumber(JsonUtil.getString(fields, "bankAccount"));
            form.setResumeText(JsonUtil.getString(fields, "bio"));

            if (form.toFieldMap().isEmpty()) {
                throw new BadRequestException("At least one web form field must be non-empty.");
            }

            ProtectedForm protectedForm = FormProtectionService.protect(form, redactionConfig);
            sendJsonResponse(exchange, 200, "{\"success\":true,\"data\":" + buildProtectedFormJson(protectedForm) + "}");
            PrivacyLogger.logScan("WEB_FORM_PROTECT", protectedForm.getScanId(),
                protectedForm.getTotalPIIDetected(), protectedForm.getProtectionStatus());
        }
    }

    // ───────────────────────────────────────────────────────
    //  Risk Analyze Handler
    // ───────────────────────────────────────────────────────
    static class RiskAnalyzeHandler implements HttpHandler {
        private final AppConfig config;

        RiskAnalyzeHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxTextBodyBytes());
            String text = JsonUtil.getString(body, "text");
            if (text == null || text.trim().isEmpty()) {
                throw new BadRequestException("Field 'text' is required and must not be empty.");
            }
            RedactionConfig redactionConfig = JsonUtil.parseConfig(JsonUtil.getObject(body, "config"));

            List<PIIEntity> detected = PIIDetectorEngine.detect(text, redactionConfig);
            Map<String, Object> analysis = RiskAnalyzer.analyze(detected);
            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(analysis));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Report Generate Handler
    // ───────────────────────────────────────────────────────
    static class ReportGenerateHandler implements HttpHandler {
        private final AppConfig config;

        ReportGenerateHandler(AppConfig config) {
            this.config = config;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> body = readJsonObject(exchange, config.getMaxTextBodyBytes());
            String text = JsonUtil.getString(body, "text");
            if (text == null || text.trim().isEmpty()) {
                throw new BadRequestException("Field 'text' is required and must not be empty.");
            }
            RedactionConfig redactionConfig = JsonUtil.parseConfig(JsonUtil.getObject(body, "config"));

            RedactionResult result = RedactionService.processAndRecord(text, redactionConfig, "report");

            @SuppressWarnings("unchecked")
            Map<String, Integer> breakdown = (Map<String, Integer>) result.getStats().get("categoryBreakdown");
            if (breakdown == null) breakdown = new LinkedHashMap<>();

            int totalDetected = (int) result.getStats().getOrDefault("totalDetected", 0);
            int totalRedacted = (int) result.getStats().getOrDefault("totalRedacted", 0);
            long processingTime = (long) result.getStats().getOrDefault("processingTimeMs", 0L);

            String overallRisk = totalDetected >= 5 ? "HIGH" : totalDetected >= 2 ? "MEDIUM" : totalDetected > 0 ? "LOW" : "NONE";
            String status = totalDetected == totalRedacted && totalDetected > 0 ? "PROTECTED" :
                           totalDetected == 0 ? "CLEAN" : "PARTIAL";

            SecurityReport report = new SecurityReport(
                (String) result.getStats().getOrDefault("scanId", ScanHistory.nextScanId()),
                status, breakdown, overallRisk, totalDetected, totalRedacted, processingTime
            );

            Map<String, Object> reportMap = new LinkedHashMap<>();
            reportMap.put("scanId", report.getScanId());
            reportMap.put("timestamp", report.getTimestamp());
            reportMap.put("status", report.getStatus());
            reportMap.put("overallRisk", report.getOverallRisk());
            reportMap.put("totalDetected", report.getTotalDetected());
            reportMap.put("totalRedacted", report.getTotalRedacted());
            reportMap.put("processingTimeMs", report.getProcessingTimeMs());
            reportMap.put("categoryBreakdown", report.getCategoryBreakdown());
            reportMap.put("originalPIIStored", report.isOriginalPIIStored());
            reportMap.put("submissionMode", report.getSubmissionMode());

            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(reportMap));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Utility Methods
    // ───────────────────────────────────────────────────────
    private static Map<String, Object> readJsonObject(HttpExchange exchange, int maxBytes) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType != null && !contentType.toLowerCase(Locale.ROOT).contains("application/json")) {
            throw new UnsupportedMediaTypeException("Content-Type must be application/json");
        }
        byte[] raw = HttpSecurity.readBoundedBody(exchange, maxBytes);
        if (raw.length == 0) {
            throw new BadRequestException("Request body must not be empty.");
        }
        String bodyStr = new String(raw, StandardCharsets.UTF_8);
        return JsonUtil.parseObjectStrict(bodyStr);
    }

    private static String buildProtectedFormJson(ProtectedForm pf) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("scanId", pf.getScanId());
        map.put("protectionStatus", pf.getProtectionStatus());
        map.put("totalPIIDetected", pf.getTotalPIIDetected());
        map.put("totalPIIRedacted", pf.getTotalPIIRedacted());
        map.put("overallRiskLevel", pf.getOverallRiskLevel());
        map.put("timestamp", pf.getTimestamp());
        map.put("protectedFields", pf.getProtectedFields());

        List<Map<String, Object>> details = new ArrayList<>();
        for (ProtectedForm.FieldProtectionDetail d : pf.getFieldDetails().values()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("fieldName", d.getFieldName());
            item.put("containsPII", d.isContainsPII());
            item.put("detectedCategory", d.getDetectedCategory());
            item.put("confidenceLevel", d.getConfidenceLevel());
            item.put("riskLevel", d.getRiskLevel());
            item.put("redactedValue", d.getRedactedValue());
            details.add(item);
        }
        map.put("fieldDetails", details);
        return JsonUtil.mapToJson(map);
    }

    static void sendJsonResponse(HttpExchange exchange, int statusCode, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(statusCode, -1);
        } else {
            exchange.sendResponseHeaders(statusCode, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        }
    }

    public static final class ManagedServer {
        private final HttpServer server;
        private final ExecutorService executor;
        private final AtomicBoolean shuttingDown;
        private final int shutdownDelaySeconds;

        ManagedServer(HttpServer server, ExecutorService executor, AtomicBoolean shuttingDown, int shutdownDelaySeconds) {
            this.server = server;
            this.executor = executor;
            this.shuttingDown = shuttingDown;
            this.shutdownDelaySeconds = shutdownDelaySeconds;
        }

        public int getPort() {
            return server.getAddress().getPort();
        }

        public void stop() {
            shuttingDown.set(true);
            server.stop(shutdownDelaySeconds);
            executor.close();
        }
    }
}
