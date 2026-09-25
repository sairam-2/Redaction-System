package com.redaction;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;

import com.redaction.model.*;
import com.redaction.redactor.RedactionService;
import com.redaction.service.FormProtectionService;
import com.redaction.service.RiskAnalyzer;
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
import java.util.*;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {
    private static final int PORT = System.getenv("PORT") != null ? Integer.parseInt(System.getenv("PORT")) : 8080;

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", PORT), 0);

        // Java 21 Virtual Threads Executor for high-concurrency requests
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        // Static files
        server.createContext("/", new StaticFileHandler());

        // Existing API endpoints
        server.createContext("/api/redact/text", new RedactTextHandler());
        server.createContext("/api/redact/file", new RedactFileHandler());
        server.createContext("/api/redact/export", new ExportFileHandler());
        server.createContext("/api/config/categories", new CategoriesConfigHandler());

        // New API endpoints
        server.createContext("/api/dashboard/stats", new DashboardStatsHandler());
        server.createContext("/api/scan/history", new ScanHistoryHandler());
        server.createContext("/api/form/protect", new FormProtectHandler());
        server.createContext("/api/form/submit", new FormSubmitHandler());
        server.createContext("/api/webform/protect", new WebFormProtectHandler());
        server.createContext("/api/risk/analyze", new RiskAnalyzeHandler());
        server.createContext("/api/report/generate", new ReportGenerateHandler());

        server.createContext("/health", exchange -> {
            String resp = "{\"status\":\"ok\",\"system\":\"SS PII Redaction System (Java 21)\",\"mode\":\"Zero Persistence\"}";
            sendJsonResponse(exchange, 200, resp);
        });

        server.start();
        System.out.println("════════════════════════════════════════════════════════════");
        System.out.println("  🛡️  SS PII Data Protection Platform (Java 21)");
        System.out.println("  Access Web Application: http://localhost:" + PORT);
        System.out.println("  Health Check: http://localhost:" + PORT + "/health");
        System.out.println("  Mode: Zero Persistence • In-Memory Processing");
        System.out.println("════════════════════════════════════════════════════════════");
    }

    // ───────────────────────────────────────────────────────
    //  Static Web Files Handler
    // ───────────────────────────────────────────────────────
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
            if (file.endsWith(".svg")) return "image/svg+xml";
            if (file.endsWith(".png")) return "image/png";
            if (file.endsWith(".ico")) return "image/x-icon";
            return "text/plain";
        }
    }

    // ───────────────────────────────────────────────────────
    //  Redact Text Endpoint
    // ───────────────────────────────────────────────────────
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

            RedactionResult result = RedactionService.processAndRecord(text != null ? text : "", config, "text");

            // Build risk analysis
            Map<String, Object> riskAnalysis = RiskAnalyzer.analyze(result.getDetectedEntities());

            String responseJson = JsonUtil.toJson(result);
            String riskJson = JsonUtil.mapToJson(riskAnalysis);

            sendJsonResponse(exchange, 200,
                "{\"success\":true,\"data\":" + responseJson + ",\"risk\":" + riskJson + "}");
            PrivacyLogger.logRequest("POST", "/api/redact/text", 200, System.currentTimeMillis() - start);
        }
    }

    // ───────────────────────────────────────────────────────
    //  Redact File Upload Handler
    // ───────────────────────────────────────────────────────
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

                String bodyStr = new String(rawBytes, StandardCharsets.ISO_8859_1);
                Pattern filenamePattern = Pattern.compile("filename=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
                Matcher fnMatcher = filenamePattern.matcher(bodyStr);
                if (fnMatcher.find()) {
                    filename = fnMatcher.group(1);
                }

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

            String textContent = DocumentParser.extractText(fileBytes, filename);
            RedactionResult result = RedactionService.processAndRecord(textContent, config, "file");
            Map<String, Object> riskAnalysis = RiskAnalyzer.analyze(result.getDetectedEntities());

            String responseJson = JsonUtil.toJson(result);
            String riskJson = JsonUtil.mapToJson(riskAnalysis);

            sendJsonResponse(exchange, 200,
                "{\"success\":true,\"filename\":\"" + filename + "\",\"data\":" + responseJson + ",\"risk\":" + riskJson + "}");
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

    // ───────────────────────────────────────────────────────
    //  Export Redacted Document Handler
    // ───────────────────────────────────────────────────────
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
            String fname;

            if ("pdf".equalsIgnoreCase(format)) {
                contentType = "application/pdf";
                fname = "redacted_document.pdf";
                bytes = PdfExporter.generatePdf(redactedText != null ? redactedText : "");
            } else if ("json".equalsIgnoreCase(format)) {
                contentType = "application/json; charset=UTF-8";
                fname = "redacted_document.json";
                bytes = ("{\n  \"redactedContent\": " + JsonUtil.escapeJson(redactedText != null ? redactedText : "") + "\n}").getBytes(StandardCharsets.UTF_8);
            } else {
                contentType = "text/plain; charset=UTF-8";
                fname = "redacted_document.txt";
                bytes = (redactedText != null ? redactedText : "").getBytes(StandardCharsets.UTF_8);
            }

            exchange.getResponseHeaders().set("Content-Type", contentType);
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + fname + "\"");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
            PrivacyLogger.logRequest("POST", "/api/redact/export", 200, System.currentTimeMillis() - start);
        }
    }

    // ───────────────────────────────────────────────────────
    //  PII Categories Config Handler
    // ───────────────────────────────────────────────────────
    static class CategoriesConfigHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            StringBuilder sb = new StringBuilder("{\"categories\":[");
            PIICategory[] cats = PIICategory.values();
            for (int i = 0; i < cats.length; i++) {
                PIICategory cat = cats[i];
                sb.append("{\"id\":\"").append(cat.name())
                  .append("\",\"label\":\"").append(cat.getDisplayName())
                  .append("\",\"description\":\"").append(cat.getDescription())
                  .append("\",\"color\":\"").append(cat.getColor())
                  .append("\",\"risk\":\"").append(cat.getRiskLevel())
                  .append("\"}");
                if (i < cats.length - 1) sb.append(",");
            }
            sb.append("]}");
            sendJsonResponse(exchange, 200, sb.toString());
        }
    }

    // ───────────────────────────────────────────────────────
    //  Dashboard Stats Handler
    // ───────────────────────────────────────────────────────
    static class DashboardStatsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> stats = ScanHistory.getDashboardStats();
            String json = JsonUtil.mapToJson(stats);
            sendJsonResponse(exchange, 200, json);
        }
    }

    // ───────────────────────────────────────────────────────
    //  Scan History Handler
    // ───────────────────────────────────────────────────────
    static class ScanHistoryHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            List<ScanHistory.ScanRecord> records = ScanHistory.getHistory();
            StringBuilder sb = new StringBuilder("{\"history\":[");
            for (int i = 0; i < records.size(); i++) {
                ScanHistory.ScanRecord r = records.get(i);
                sb.append("{\"scanId\":\"").append(r.scanId)
                  .append("\",\"timestamp\":").append(r.timestamp)
                  .append(",\"scanType\":\"").append(r.scanType)
                  .append("\",\"piiDetected\":").append(r.piiDetected)
                  .append(",\"piiRedacted\":").append(r.piiRedacted)
                  .append(",\"riskLevel\":\"").append(r.riskLevel)
                  .append("\",\"status\":\"").append(r.status)
                  .append("\",\"processingTimeMs\":").append(r.processingTimeMs)
                  .append(",\"categoryBreakdown\":");
                sb.append(JsonUtil.mapToJson(new LinkedHashMap<>(r.categoryBreakdown)));
                sb.append("}");
                if (i < records.size() - 1) sb.append(",");
            }
            sb.append("]}");
            sendJsonResponse(exchange, 200, sb.toString());
        }
    }

    // ───────────────────────────────────────────────────────
    //  Form Protection Handler (Scan & Protect)
    // ───────────────────────────────────────────────────────
    static class FormProtectHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);

            // Build SecureForm from JSON
            SecureForm form = new SecureForm();
            form.setFullName(JsonUtil.parseString(body, "fullName"));
            form.setDateOfBirth(JsonUtil.parseString(body, "dateOfBirth"));
            form.setGender(JsonUtil.parseString(body, "gender"));
            form.setPhone(JsonUtil.parseString(body, "phone"));
            form.setAlternatePhone(JsonUtil.parseString(body, "alternatePhone"));
            form.setEmail(JsonUtil.parseString(body, "email"));
            form.setAddress(JsonUtil.parseString(body, "address"));
            form.setCity(JsonUtil.parseString(body, "city"));
            form.setState(JsonUtil.parseString(body, "state"));
            form.setPincode(JsonUtil.parseString(body, "pincode"));
            form.setAadhaarNumber(JsonUtil.parseString(body, "aadhaarNumber"));
            form.setPanNumber(JsonUtil.parseString(body, "panNumber"));
            form.setBankAccountNumber(JsonUtil.parseString(body, "bankAccountNumber"));
            form.setIfscCode(JsonUtil.parseString(body, "ifscCode"));
            form.setEmergencyContact(JsonUtil.parseString(body, "emergencyContact"));
            form.setResumeText(JsonUtil.parseString(body, "resumeText"));

            // Parse redaction config
            String configJson = extractJsonObject(body, "config");
            RedactionConfig config = JsonUtil.parseConfig(configJson);

            // PROTECT: SecureForm → ProtectedForm
            ProtectedForm protectedForm = FormProtectionService.protect(form, config);

            // Build response JSON
            String json = buildProtectedFormJson(protectedForm);

            sendJsonResponse(exchange, 200, "{\"success\":true,\"data\":" + json + "}");
            PrivacyLogger.logScan("FORM_PROTECT", protectedForm.getScanId(),
                protectedForm.getTotalPIIDetected(), protectedForm.getProtectionStatus());
            PrivacyLogger.logRequest("POST", "/api/form/protect", 200, System.currentTimeMillis() - start);
        }
    }

    // ───────────────────────────────────────────────────────
    //  Protected Form Submit Handler
    // ───────────────────────────────────────────────────────
    static class FormSubmitHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);

            // Parse protected fields (these are ALREADY redacted values)
            Map<String, String> protectedFields = new LinkedHashMap<>();
            String fieldsJson = extractJsonObject(body, "protectedFields");
            if (fieldsJson != null) {
                // Simple field extraction
                String[] fieldNames = {"Full Name", "Date of Birth", "Gender", "Phone Number",
                    "Alternate Phone", "Email", "Address", "City", "State", "Pincode",
                    "Aadhaar Number", "PAN Number", "Bank Account Number", "IFSC Code",
                    "Emergency Contact", "Resume / Bio-data"};
                for (String fn : fieldNames) {
                    String val = JsonUtil.parseString(fieldsJson, fn);
                    if (val != null) protectedFields.put(fn, val);
                }
            }

            // Build submission response — only protected data was received
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("success", true);
            result.put("message", "Protected data submitted successfully");
            result.put("submittedFields", protectedFields);
            result.put("originalPIIStored", false);
            result.put("submissionMode", "PROTECTED_DATA_ONLY");
            result.put("timestamp", System.currentTimeMillis());

            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(result));
            PrivacyLogger.logRequest("POST", "/api/form/submit", 200, System.currentTimeMillis() - start);
        }
    }

    // ───────────────────────────────────────────────────────
    //  Web Form Protection Handler (Demo)
    // ───────────────────────────────────────────────────────
    static class WebFormProtectHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            long start = System.currentTimeMillis();
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);

            // Parse all form fields as key-value pairs
            String fieldsJson = extractJsonObject(body, "fields");
            String configJson = extractJsonObject(body, "config");
            RedactionConfig config = JsonUtil.parseConfig(configJson);

            // Build SecureForm from generic fields
            SecureForm form = new SecureForm();
            if (fieldsJson != null) {
                form.setFullName(JsonUtil.parseString(fieldsJson, "name"));
                form.setEmail(JsonUtil.parseString(fieldsJson, "email"));
                form.setPhone(JsonUtil.parseString(fieldsJson, "phone"));
                form.setAddress(JsonUtil.parseString(fieldsJson, "address"));
                form.setCity(JsonUtil.parseString(fieldsJson, "city"));
                form.setAadhaarNumber(JsonUtil.parseString(fieldsJson, "aadhaar"));
                form.setPanNumber(JsonUtil.parseString(fieldsJson, "pan"));
                form.setDateOfBirth(JsonUtil.parseString(fieldsJson, "dob"));
                form.setBankAccountNumber(JsonUtil.parseString(fieldsJson, "bankAccount"));
                form.setResumeText(JsonUtil.parseString(fieldsJson, "bio"));
            }

            ProtectedForm protectedForm = FormProtectionService.protect(form, config);
            String json = buildProtectedFormJson(protectedForm);

            sendJsonResponse(exchange, 200, "{\"success\":true,\"data\":" + json + "}");
            PrivacyLogger.logScan("WEB_FORM_PROTECT", protectedForm.getScanId(),
                protectedForm.getTotalPIIDetected(), protectedForm.getProtectionStatus());
            PrivacyLogger.logRequest("POST", "/api/webform/protect", 200, System.currentTimeMillis() - start);
        }
    }

    // ───────────────────────────────────────────────────────
    //  Risk Analyze Handler
    // ───────────────────────────────────────────────────────
    static class RiskAnalyzeHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String text = JsonUtil.parseString(body, "text");
            String configJson = extractJsonObject(body, "config");
            RedactionConfig config = JsonUtil.parseConfig(configJson);

            List<PIIEntity> detected = com.redaction.detector.PIIDetectorEngine.detect(
                text != null ? text : "", config);
            Map<String, Object> analysis = RiskAnalyzer.analyze(detected);

            sendJsonResponse(exchange, 200, JsonUtil.mapToJson(analysis));
        }
    }

    // ───────────────────────────────────────────────────────
    //  Report Generate Handler
    // ───────────────────────────────────────────────────────
    static class ReportGenerateHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJsonResponse(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }

            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String text = JsonUtil.parseString(body, "text");
            String configJson = extractJsonObject(body, "config");
            RedactionConfig config = JsonUtil.parseConfig(configJson);

            RedactionResult result = RedactionService.processAndRecord(text != null ? text : "", config, "report");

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

    private static String buildProtectedFormJson(ProtectedForm pf) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"scanId\":\"").append(pf.getScanId()).append("\",");
        sb.append("\"protectionStatus\":\"").append(pf.getProtectionStatus()).append("\",");
        sb.append("\"totalPIIDetected\":").append(pf.getTotalPIIDetected()).append(",");
        sb.append("\"totalPIIRedacted\":").append(pf.getTotalPIIRedacted()).append(",");
        sb.append("\"overallRiskLevel\":\"").append(pf.getOverallRiskLevel()).append("\",");
        sb.append("\"timestamp\":").append(pf.getTimestamp()).append(",");

        // Protected fields
        sb.append("\"protectedFields\":{");
        int fieldCount = 0;
        for (Map.Entry<String, String> entry : pf.getProtectedFields().entrySet()) {
            if (fieldCount > 0) sb.append(",");
            sb.append(JsonUtil.escapeJson(entry.getKey())).append(":")
              .append(JsonUtil.escapeJson(entry.getValue()));
            fieldCount++;
        }
        sb.append("},");

        // Field details
        sb.append("\"fieldDetails\":[");
        int detailCount = 0;
        for (Map.Entry<String, ProtectedForm.FieldProtectionDetail> entry : pf.getFieldDetails().entrySet()) {
            if (detailCount > 0) sb.append(",");
            ProtectedForm.FieldProtectionDetail d = entry.getValue();
            sb.append("{\"fieldName\":").append(JsonUtil.escapeJson(d.getFieldName()));
            sb.append(",\"containsPII\":").append(d.isContainsPII());
            sb.append(",\"detectedCategory\":\"").append(d.getDetectedCategory()).append("\"");
            sb.append(",\"confidenceLevel\":\"").append(d.getConfidenceLevel()).append("\"");
            sb.append(",\"riskLevel\":\"").append(d.getRiskLevel()).append("\"");
            sb.append(",\"redactedValue\":").append(JsonUtil.escapeJson(d.getRedactedValue()));
            sb.append("}");
            detailCount++;
        }
        sb.append("]");

        sb.append("}");
        return sb.toString();
    }

    static void sendJsonResponse(HttpExchange exchange, int statusCode, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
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
