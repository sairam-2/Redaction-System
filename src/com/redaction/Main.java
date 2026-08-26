package com.redaction;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;

import com.redaction.model.*;
import com.redaction.redactor.RedactionService;
import com.redaction.parser.DocumentParser;
import com.redaction.exporter.PdfExporter;
import com.redaction.util.JsonUtil;
import com.redaction.util.PrivacyLogger;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {
    private static final int PORT = System.getenv("PORT") != null ? Integer.parseInt(System.getenv("PORT")) : 8080;

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", PORT), 0);

        // Java 21 Virtual Threads Executor for high-concurrency requests
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        // Context Endpoints
        server.createContext("/", new StaticFileHandler());
        server.createContext("/api/redact/text", new RedactTextHandler());
        server.createContext("/api/redact/file", new RedactFileHandler());
        server.createContext("/api/redact/export", new ExportFileHandler());
        server.createContext("/api/config/categories", new CategoriesConfigHandler());
        server.createContext("/health", exchange -> {
            String resp = "{\"status\":\"ok\",\"system\":\"Sai PII Redaction System (Java 21)\"}";
            sendJsonResponse(exchange, 200, resp);
        });

        server.start();
        System.out.println("================================────────────────────");
        System.out.println("🔒 Sai PII Redaction Web Server running on port " + PORT);
        System.out.println("   Access Web Application: http://localhost:" + PORT);
        System.out.println("   Health Check Endpoint: http://localhost:" + PORT + "/health");
        System.out.println("================================────────────────────");
    }

    // 1. Static Web Files Handler
    static class StaticFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            String path = exchange.getRequestURI().getPath();
            
            // Strip leading slashes to prevent Windows Paths.get absolute root resolution
            while (path.startsWith("/")) {
                path = path.substring(1);
            }
            if (path.isEmpty()) {
                path = "index.html";
            }

            Path filePath = Paths.get("static", path).normalize();
            if (!Files.exists(filePath) || Files.isDirectory(filePath)) {
                filePath = Paths.get("static", "index.html");
            }

            if (Files.exists(filePath)) {
                byte[] bytes = Files.readAllBytes(filePath);
                String contentType = getMimeType(filePath.toString());
                exchange.getResponseHeaders().set("Content-Type", contentType);
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
                PrivacyLogger.logRequest(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), 200, System.currentTimeMillis() - start);
            } else {
                sendJsonResponse(exchange, 404, "{\"error\":\"File Not Found\"}");
                PrivacyLogger.logRequest(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), 404, System.currentTimeMillis() - start);
            }
        }

        private String getMimeType(String file) {
            if (file.endsWith(".html")) return "text/html; charset=UTF-8";
            if (file.endsWith(".css")) return "text/css; charset=UTF-8";
            if (file.endsWith(".js")) return "application/javascript; charset=UTF-8";
            if (file.endsWith(".json")) return "application/json; charset=UTF-8";
            return "text/plain";
        }
    }

    // 2. Redact Text Endpoint
    static class RedactTextHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String text = JsonUtil.parseString(body, "text");
            String configJson = extractJsonObject(body, "config");
            RedactionConfig config = JsonUtil.parseConfig(configJson);

            RedactionResult result = RedactionService.process(text != null ? text : "", config);
            String responseJson = JsonUtil.toJson(result);

            sendJsonResponse(exchange, 200, "{\"success\":true,\"data\":" + responseJson + "}");
            PrivacyLogger.logRequest("POST", "/api/redact/text", 200, System.currentTimeMillis() - start);
        }
    }

    // 3. Redact File Upload Handler (Multipart & Binary Document Support)
    static class RedactFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            byte[] rawBytes = exchange.getRequestBody().readAllBytes();
            String contentTypeHeader = exchange.getRequestHeaders().getFirst("Content-Type");

            String filename = "document.txt";
            byte[] fileBytes = rawBytes;
            RedactionConfig config = new RedactionConfig();

            if (contentTypeHeader != null && contentTypeHeader.contains("multipart/form-data")) {
                String boundary = contentTypeHeader.substring(contentTypeHeader.indexOf("boundary=") + 9).trim();
                if (boundary.startsWith("\"") && boundary.endsWith("\"")) {
                    boundary = boundary.substring(1, boundary.length() - 1);
                }

                // Multipart extraction
                String bodyStr = new String(rawBytes, StandardCharsets.ISO_8859_1);
                Pattern filenamePattern = Pattern.compile("filename=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
                Matcher fnMatcher = filenamePattern.matcher(bodyStr);
                if (fnMatcher.find()) {
                    filename = fnMatcher.group(1);
                }

                // Config payload extraction from multipart
                int configIdx = bodyStr.indexOf("name=\"config\"");
                if (configIdx != -1) {
                    int configStart = bodyStr.indexOf("\r\n\r\n", configIdx);
                    if (configStart != -1) {
                        int configEnd = bodyStr.indexOf("--" + boundary, configStart);
                        if (configEnd != -1) {
                            String configJson = bodyStr.substring(configStart + 4, configEnd).trim();
                            config = JsonUtil.parseConfig(configJson);
                        }
                    }
                }

                // Extract file content bytes from multipart body
                int fileHeaderIdx = bodyStr.indexOf("filename=");
                if (fileHeaderIdx != -1) {
                    int dataStart = bodyStr.indexOf("\r\n\r\n", fileHeaderIdx);
                    if (dataStart != -1) {
                        dataStart += 4;
                        byte[] boundaryBytes = ("\r\n--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
                        int dataEnd = indexOfBytes(rawBytes, boundaryBytes, dataStart);
                        if (dataEnd != -1) {
                            fileBytes = new byte[dataEnd - dataStart];
                            System.arraycopy(rawBytes, dataStart, fileBytes, 0, fileBytes.length);
                        }
                    }
                }
            }

            // Extract document text using unified DocumentParser
            String textContent = DocumentParser.extractText(fileBytes, filename);
            RedactionResult result = RedactionService.process(textContent, config);
            String responseJson = JsonUtil.toJson(result);

            sendJsonResponse(exchange, 200, "{\"success\":true,\"filename\":\"" + filename + "\",\"data\":" + responseJson + "}");
            PrivacyLogger.logRequest("POST", "/api/redact/file", 200, System.currentTimeMillis() - start);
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
    }

    // 4. Export Redacted Document Handler
    static class ExportFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String redactedText = JsonUtil.parseString(body, "redactedText");
            String format = JsonUtil.parseString(body, "targetFormat");
            if (format == null) format = "txt";

            byte[] bytes;
            String contentType;
            String filename;

            if ("pdf".equalsIgnoreCase(format)) {
                contentType = "application/pdf";
                filename = "redacted_document.pdf";
                bytes = PdfExporter.generatePdf(redactedText != null ? redactedText : "");
            } else if ("json".equalsIgnoreCase(format)) {
                contentType = "application/json; charset=UTF-8";
                filename = "redacted_document.json";
                bytes = ("{\n  \"redactedContent\": " + JsonUtil.escapeJson(redactedText != null ? redactedText : "") + "\n}").getBytes(StandardCharsets.UTF_8);
            } else {
                contentType = "text/plain; charset=UTF-8";
                filename = "redacted_document.txt";
                bytes = (redactedText != null ? redactedText : "").getBytes(StandardCharsets.UTF_8);
            }

            exchange.getResponseHeaders().set("Content-Type", contentType);
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + filename + "\"");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
            PrivacyLogger.logRequest("POST", "/api/redact/export", 200, System.currentTimeMillis() - start);
        }
    }

    // 5. PII Categories Config Handler
    static class CategoriesConfigHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String json = "{\"categories\":["
                + "{\"id\":\"NAME\",\"label\":\"Person Names\",\"description\":\"Full names and honorific titles\",\"color\":\"#3b82f6\"},"
                + "{\"id\":\"PHONE\",\"label\":\"Phone Numbers\",\"description\":\"10-digit telephone numbers\",\"color\":\"#10b981\"},"
                + "{\"id\":\"AADHAR\",\"label\":\"Aadhaar Number\",\"description\":\"12-digit Indian Aadhaar ID\",\"color\":\"#f43f5e\"},"
                + "{\"id\":\"EMAIL\",\"label\":\"Email Addresses\",\"description\":\"RFC 5322 email addresses\",\"color\":\"#8b5cf6\"},"
                + "{\"id\":\"ADDRESS\",\"label\":\"Physical Addresses\",\"description\":\"Street and home addresses\",\"color\":\"#f59e0b\"},"
                + "{\"id\":\"SSN\",\"label\":\"Social Security / Tax ID\",\"description\":\"US SSN numbers\",\"color\":\"#ef4444\"},"
                + "{\"id\":\"BANK_ACCOUNT\",\"label\":\"Bank Account & IBAN\",\"description\":\"IBAN and account numbers\",\"color\":\"#06b6d4\"},"
                + "{\"id\":\"CREDIT_CARD\",\"label\":\"Credit / Debit Cards\",\"description\":\"13-19 digit cards (Luhn verified)\",\"color\":\"#ec4899\"},"
                + "{\"id\":\"DOB\",\"label\":\"Dates of Birth\",\"description\":\"Birth dates and year patterns\",\"color\":\"#6366f1\"},"
                + "{\"id\":\"IP_ADDRESS\",\"label\":\"IP Addresses\",\"description\":\"IPv4 and IPv6 network addresses\",\"color\":\"#14b8a6\"},"
                + "{\"id\":\"GOVT_ID\",\"label\":\"Government ID / Passport\",\"description\":\"Passport and driver license numbers\",\"color\":\"#84cc16\"},"
                + "{\"id\":\"CUSTOM\",\"label\":\"Custom Keywords / Regex\",\"description\":\"User custom terms and regex\",\"color\":\"#a855f7\"}"
                + "]}";
            sendJsonResponse(exchange, 200, json);
        }
    }

    private static void sendJsonResponse(HttpExchange exchange, int statusCode, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String extractJsonObject(String json, String field) {
        if (json == null) return null;
        int idx = json.indexOf("\"" + field + "\"");
        if (idx == -1) return null;
        int start = json.indexOf("{", idx);
        if (start == -1) return null;
        int depth = 0;
        for (int i = start; i < json.length(); i++) {
            if (json.charAt(i) == '{') depth++;
            if (json.charAt(i) == '}') depth--;
            if (depth == 0) return json.substring(start, i + 1);
        }
        return null;
    }
}
