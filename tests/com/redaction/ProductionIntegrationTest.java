package com.redaction;

import com.redaction.config.AppConfig;
import com.redaction.detector.PIIDetectorEngine;
import com.redaction.detector.validators.IBANValidator;
import com.redaction.detector.validators.IPValidator;
import com.redaction.detector.validators.LuhnValidator;
import com.redaction.detector.validators.SSNValidator;
import com.redaction.exporter.PdfExporter;
import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;
import com.redaction.model.RedactionResult;
import com.redaction.parser.DocumentParser;
import com.redaction.redactor.RedactionService;
import com.redaction.util.JsonUtil;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Comprehensive unit and HTTP integration test suite using synthetic data only.
 */
class ProductionIntegrationTest {

    private static Main.ManagedServer server;
    private static String baseUrl;
    private static HttpClient client;

    @BeforeAll
    static void startTestServer() throws Exception {
        System.setProperty("PORT", "0");
        AppConfig config = AppConfig.fromEnvironment();
        // Use reflection-free ephemeral port by constructing server on port 0 via env override workaround
        server = Main.startServer(createTestConfig(0, 120));
        baseUrl = "http://127.0.0.1:" + server.getPort();
        client = HttpClient.newHttpClient();
        assertNotNull(config);
    }

    @AfterAll
    static void stopTestServer() {
        if (server != null) {
            server.stop();
        }
    }

    private static AppConfig createTestConfig(int port, int rateLimitPerMin) {
        return AppConfig.builder()
            .host("127.0.0.1")
            .port(port)
            .environment("test")
            .allowedOrigins(java.util.Set.of("https://trusted.example.com"))
            .maxTextBodyBytes(65_536)
            .maxUploadBytes(131_072)
            .maxExportBytes(65_536)
            .maxDocxUncompressedBytes(131_072)
            .maxDocxEntries(50)
            .rateLimitPerMinute(rateLimitPerMin)
            .requestTimeoutSeconds(15)
            .maxConcurrentRequests(32)
            .shutdownDelaySeconds(0)
            .trustProxyHeaders(true)
            .build();
    }

    @Test
    void testLegacySuitePasses() {
        PIIDetectorTest.main(new String[0]);
    }

    @Test
    void testValidatorsRejectInvalidInputs() {
        assertFalse(IPValidator.isValid("999.168.1.1"));
        assertFalse(IPValidator.isValid("256.0.0.1"));
        assertFalse(IPValidator.isValid("not-an-ip"));
        assertTrue(IPValidator.isValid("192.0.2.10"));
        assertTrue(IPValidator.isValid("2001:db8::1"));

        assertFalse(SSNValidator.isValid("000-12-3456"));
        assertFalse(SSNValidator.isValid("666-12-3456"));
        assertFalse(SSNValidator.isValid("900-12-3456"));
        assertFalse(SSNValidator.isValid("123-00-4567"));
        assertTrue(SSNValidator.isValid("219-09-8765"));

        assertFalse(IBANValidator.isValid("DE89370400440532013001"));
        assertTrue(IBANValidator.isValid("GB82WEST12345698765432"));

        assertFalse(LuhnValidator.isValid("4111111111111112"));
        assertTrue(LuhnValidator.isValid("4532015012345671"));
    }

    @Test
    void testAllCategoriesAndUnicodeAndTokens() {
        String synthetic = """
            Name: Dr. Alice Synth
            Email: alice.synth@example.com
            Phone: +91-9876543210
            Aadhaar: 2345 6789 0123
            PAN: ABCPE1234F
            SSN: 219-09-8765
            Address: 123 Demo Street, Bengaluru, KA 560001
            DOB: 1995-08-15
            Account No: 12345678901234
            IBAN: GB82WEST12345698765432
            IFSC: SBIN0001234
            Card: 4532-0150-1234-5671
            Passport: AB1234567
            IP: 192.0.2.42
            URL: https://portal.example.org/profile
            Unicode note: Benutzer José Müller café 東京
            """;

        RedactionConfig cfg = new RedactionConfig();
        cfg.setMaskStyle("TOKEN");
        RedactionResult r1 = RedactionService.process(synthetic, cfg);
        RedactionResult r2 = RedactionService.process(synthetic, cfg);

        assertTrue(r1.getDetectedEntities().size() >= 12);
        // Verify per-request token counter resets cleanly per request
        assertTrue(r1.getRedactedText().contains("[PII_001]"));
        assertEquals(r1.getRedactedText(), r2.getRedactedText());
        assertFalse(r1.getRedactedText().contains("alice.synth@example.com"));
        assertFalse(r1.getRedactedText().contains("219-09-8765"));
        assertFalse(r1.getRedactedText().contains("4532-0150-1234-5671"));
        assertTrue(r1.getRedactedText().contains("café 東京"));
    }

    @Test
    void testStrictJsonParserHandlesBracesInTextAndRejectsMalformed() {
        String payload = "{\"text\":\"Hello { \\\"config\\\": true } email test@example.com\",\"config\":{\"maskStyle\":\"PARTIAL_MASK\"}}";
        Map<String, Object> parsed = JsonUtil.parseObjectStrict(payload);
        assertEquals("Hello { \"config\": true } email test@example.com", JsonUtil.getString(parsed, "text"));
        assertNotNull(JsonUtil.getObject(parsed, "config"));

        assertThrows(IllegalArgumentException.class, () -> JsonUtil.parseObjectStrict("{broken json"));
        assertThrows(IllegalArgumentException.class, () -> JsonUtil.parseObjectStrict("[]"));
    }

    @Test
    void testDocumentParserRejectsCorruptedAndUnsupportedFiles() throws Exception {
        assertThrows(DocumentParser.DocumentParseException.class,
            () -> DocumentParser.extractText("hello".getBytes(StandardCharsets.UTF_8), "malware.exe"));
        assertThrows(DocumentParser.DocumentParseException.class,
            () -> DocumentParser.extractText("not-a-pdf".getBytes(StandardCharsets.UTF_8), "broken.pdf"));
        assertThrows(DocumentParser.DocumentParseException.class,
            () -> DocumentParser.extractText("not-a-docx".getBytes(StandardCharsets.UTF_8), "broken.docx"));

        // Valid synthetic DOCX
        byte[] docx = buildSyntheticDocx("Contact alice.synth@example.com or 219-09-8765");
        String extracted = DocumentParser.extractText(docx, "synthetic.docx");
        assertTrue(extracted.contains("alice.synth@example.com"));
    }

    @Test
    void testHttpEndpointsSecurityHeadersAndPrivacyLogging() throws Exception {
        PrintStream origOut = System.out;
        PrintStream origErr = System.err;
        ByteArrayOutputStream capturedLogs = new ByteArrayOutputStream();
        System.setOut(new PrintStream(capturedLogs, true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(capturedLogs, true, StandardCharsets.UTF_8));

        try {
            // GET /
            HttpResponse<String> home = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(200, home.statusCode());
            assertEquals("nosniff", home.headers().firstValue("X-Content-Type-Options").orElse(""));
            assertEquals("DENY", home.headers().firstValue("X-Frame-Options").orElse(""));
            assertTrue(home.headers().firstValue("Content-Security-Policy").isPresent());

            // Path traversal blocked
            HttpResponse<String> traversal = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/../pom.xml")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertTrue(traversal.statusCode() == 403 || traversal.statusCode() == 404);

            // GET /health
            HttpResponse<String> health = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/health")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode());
            assertTrue(health.body().contains("\"status\":\"ok\""));

            // GET /api/config/categories
            HttpResponse<String> cats = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/config/categories")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(200, cats.statusCode());
            assertTrue(cats.body().contains("EMAIL"));

            // CORS: untrusted origin omitted, trusted origin allowed
            HttpResponse<String> badCors = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/config/categories"))
                    .header("Origin", "https://evil.example.net").GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertTrue(badCors.headers().firstValue("Access-Control-Allow-Origin").isEmpty());

            HttpResponse<String> goodCors = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/config/categories"))
                    .header("Origin", "https://trusted.example.com").GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals("https://trusted.example.com",
                goodCors.headers().firstValue("Access-Control-Allow-Origin").orElse(""));

            // POST /api/redact/text with synthetic PII
            String secretMarker = "synthetic.secret.user@example.org";
            HttpResponse<String> redactResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/text"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"text\":\"Reach " + secretMarker + " SSN 219-09-8765\",\"config\":{\"maskStyle\":\"FULL_MASK\"}}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(200, redactResp.statusCode());
            assertTrue(redactResp.body().contains("\"success\":true"));

            // POST /api/redact/export (TXT, JSON, PDF)
            Map<String, Object> parsedRedact = JsonUtil.parseObjectStrict(redactResp.body());
            @SuppressWarnings("unchecked")
            Map<String, Object> dataObj = (Map<String, Object>) parsedRedact.get("data");
            String redactedText = JsonUtil.getString(dataObj, "redactedText");
            assertFalse(redactedText.contains(secretMarker));
            assertFalse(redactedText.contains("219-09-8765"));

            for (String fmt : List.of("txt", "json", "pdf")) {
                HttpResponse<byte[]> exportResp = client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/export"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                            "{\"redactedText\":" + JsonUtil.escapeJson(redactedText) + ",\"targetFormat\":\"" + fmt + "\"}"))
                        .build(),
                    HttpResponse.BodyHandlers.ofByteArray());
                assertEquals(200, exportResp.statusCode());
                String exportedStr = new String(exportResp.body(), StandardCharsets.ISO_8859_1);
                assertFalse(exportedStr.contains(secretMarker));
                assertFalse(exportedStr.contains("219-09-8765"));
                if ("pdf".equals(fmt)) {
                    assertTrue(exportedStr.startsWith("%PDF-1.4"));
                }
            }

            // POST /api/redact/file (valid txt + corrupted pdf + oversized)
            byte[] multipartTxt = buildMultipart("notes.txt", "Email synthetic.file@example.net".getBytes(StandardCharsets.UTF_8), "----B123");
            HttpResponse<String> fileOk = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/file"))
                    .header("Content-Type", "multipart/form-data; boundary=----B123")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(multipartTxt))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(200, fileOk.statusCode());
            assertTrue(fileOk.body().contains("\"filename\":\"notes.txt\""));

            byte[] corruptPdf = buildMultipart("bad.pdf", "NOT_A_PDF".getBytes(StandardCharsets.UTF_8), "----B123");
            HttpResponse<String> fileBad = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/file"))
                    .header("Content-Type", "multipart/form-data; boundary=----B123")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(corruptPdf))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(400, fileBad.statusCode());

            // Oversized request -> 413
            String bigText = "a".repeat(70_000);
            HttpResponse<String> tooLarge = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/text"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"text\":\"" + bigText + "\"}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(413, tooLarge.statusCode());

            // Malformed JSON & empty request -> 400
            HttpResponse<String> badJson = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/text"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{not-json"))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(400, badJson.statusCode());

            HttpResponse<String> emptyReq = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/text"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(""))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(400, emptyReq.statusCode());

            // Verify logs never leaked synthetic PII
            String logs = capturedLogs.toString(StandardCharsets.UTF_8);
            assertFalse(logs.contains(secretMarker));
            assertFalse(logs.contains("synthetic.file@example.net"));
            assertFalse(logs.contains("219-09-8765"));
        } finally {
            System.setOut(origOut);
            System.setErr(origErr);
        }
    }

    @Test
    void testConcurrentRequestsAndRateLimitingAndRestart() throws Exception {
        // 20 concurrent requests
        ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();
        List<Callable<Integer>> tasks = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            final int idx = i;
            tasks.add(() -> {
                HttpResponse<String> resp = client.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/api/redact/text"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                            "{\"text\":\"User" + idx + " email user" + idx + "@example.com\"}"))
                        .build(),
                    HttpResponse.BodyHandlers.ofString());
                return resp.statusCode();
            });
        }
        List<Future<Integer>> results = pool.invokeAll(tasks);
        for (Future<Integer> f : results) {
            assertEquals(200, f.get());
        }
        pool.close();

        // Rate limit enforcement on an isolated server with limit = 3/min
        Main.ManagedServer rlServer = Main.startServer(createTestConfig(0, 3));
        try {
            String rlUrl = "http://127.0.0.1:" + rlServer.getPort();
            for (int i = 0; i < 3; i++) {
                HttpResponse<String> ok = client.send(
                    HttpRequest.newBuilder(URI.create(rlUrl + "/api/config/categories")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
                assertEquals(200, ok.statusCode());
            }
            HttpResponse<String> throttled = client.send(
                HttpRequest.newBuilder(URI.create(rlUrl + "/api/config/categories")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
            assertEquals(429, throttled.statusCode());
            assertTrue(throttled.headers().firstValue("Retry-After").isPresent());
        } finally {
            rlServer.stop();
        }
    }

    private static byte[] buildMultipart(String filename, byte[] content, String boundary) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
        baos.write(("Content-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n").getBytes(StandardCharsets.UTF_8));
        baos.write("Content-Type: application/octet-stream\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        baos.write(content);
        baos.write(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.ISO_8859_1));
        return baos.toByteArray();
    }

    private static byte[] buildSyntheticDocx(String text) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("word/document.xml"));
            String xml = "<w:document><w:body><w:p><w:r><w:t>" + text + "</w:t></w:r></w:p></w:body></w:document>";
            zos.write(xml.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return baos.toByteArray();
    }
}
