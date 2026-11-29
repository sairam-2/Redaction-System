package com.redaction;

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

import java.nio.charset.StandardCharsets;
import java.util.List;

public class PIIDetectorTest {

    public static void main(String[] args) {
        System.out.println("🧪 Running Java 21 PII Detector & Document Parser Unit Test Suite...\n");
        int passed = 0;
        int failed = 0;

        RedactionConfig config = new RedactionConfig();

        // Test 1: Email detection
        try {
            String sample = "Contact Dr. Alice Smith at alice.smith@example.com for info.";
            List<PIIEntity> entities = PIIDetectorEngine.detect(sample, config);
            boolean hasEmail = entities.stream().anyMatch(e -> "EMAIL".equals(e.getCategory()) && "alice.smith@example.com".equals(e.getText()));
            if (hasEmail) {
                System.out.println("✅ TEST 1 PASSED: Email address detected correctly.");
                passed++;
            } else {
                System.err.println("❌ TEST 1 FAILED: Email address not detected.");
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 1 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 2: Credit card Luhn validation
        try {
            String sample = "Card number 4532-0150-1234-5671 is valid, but 1234-5678-9012-3456 is invalid.";
            List<PIIEntity> entities = PIIDetectorEngine.detect(sample, config);
            long cardCount = entities.stream().filter(e -> "CREDIT_CARD".equals(e.getCategory())).count();
            if (cardCount == 1) {
                System.out.println("✅ TEST 2 PASSED: Luhn algorithm correctly filtered fake credit card.");
                passed++;
            } else {
                System.err.println("❌ TEST 2 FAILED: Card count expected 1 but got " + cardCount);
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 2 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 3: SSN range validation
        try {
            String sample = "SSN is 219-09-8765, ignore 000-12-3456.";
            List<PIIEntity> entities = PIIDetectorEngine.detect(sample, config);
            long ssnCount = entities.stream().filter(e -> "SSN".equals(e.getCategory())).count();
            if (ssnCount == 1) {
                System.out.println("✅ TEST 3 PASSED: Valid SSN range verified.");
                passed++;
            } else {
                System.err.println("❌ TEST 3 FAILED: SSN count expected 1 but got " + ssnCount);
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 3 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 4: Redaction category mask transformation
        try {
            String sample = "User john.doe@corp.org from 192.168.1.1 logged in.";
            config.setMaskStyle("CATEGORY");
            RedactionResult result = RedactionService.process(sample, config);
            if (result.getRedactedText().contains("[EMAIL REDACTED]") &&
                result.getRedactedText().contains("[IP_ADDRESS REDACTED]") &&
                result.getRedactedText().contains("logged in.")) {
                System.out.println("✅ TEST 4 PASSED: Category mask transformation applied.");
                passed++;
            } else {
                System.err.println("❌ TEST 4 FAILED: Redacted text unexpected: " + result.getRedactedText());
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 4 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 5: IBAN Modulo-97 Checksum Validation
        try {
            boolean validIban = IBANValidator.isValid("GB82WEST12345698765432");
            boolean invalidIban = IBANValidator.isValid("US000000000000000000");
            if (validIban && !invalidIban) {
                System.out.println("✅ TEST 5 PASSED: IBAN Modulo-97 checksum validated.");
                passed++;
            } else {
                System.err.println("❌ TEST 5 FAILED: IBAN checksum check failed.");
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 5 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 6: IP Octet Bounds Validation
        try {
            boolean validIp = IPValidator.isValid("192.168.1.50");
            boolean invalidIp = IPValidator.isValid("999.168.1.50");
            if (validIp && !invalidIp) {
                System.out.println("✅ TEST 6 PASSED: IP address octet bounds verified.");
                passed++;
            } else {
                System.err.println("❌ TEST 6 FAILED: IP octet check failed.");
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 6 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 7: DocumentParser Plain Text Extraction
        try {
            byte[] textBytes = "Patient: Dr. Jane Doe (phone 555-123-4567)".getBytes(StandardCharsets.UTF_8);
            String parsedText = DocumentParser.extractText(textBytes, "notes.txt");
            if (parsedText.contains("Jane Doe")) {
                System.out.println("✅ TEST 7 PASSED: DocumentParser successfully parsed plain text content.");
                passed++;
            } else {
                System.err.println("❌ TEST 7 FAILED: DocumentParser plain text check failed.");
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 7 FAILED with exception: " + e.getMessage());
            failed++;
        }

        // Test 8: PdfExporter PDF Generation
        try {
            byte[] pdfBytes = PdfExporter.generatePdf("Sample Redacted Document Text");
            String pdfHeader = new String(pdfBytes, 0, Math.min(pdfBytes.length, 10), StandardCharsets.ISO_8859_1);
            if (pdfHeader.startsWith("%PDF-1.4")) {
                System.out.println("✅ TEST 8 PASSED: PdfExporter successfully generated valid PDF 1.4 document (" + pdfBytes.length + " bytes).");
                passed++;
            } else {
                System.err.println("❌ TEST 8 FAILED: PDF document header invalid: " + pdfHeader);
                failed++;
            }
        } catch (Exception e) {
            System.err.println("❌ TEST 8 FAILED with exception: " + e.getMessage());
            failed++;
        }

        System.out.println("\n================================────────");
        System.out.println("📊 Test Suite Summary: " + passed + " Passed, " + failed + " Failed.");
        System.out.println("================================────────");

        if (failed > 0) {
            System.exit(1);
        }
    }
}
