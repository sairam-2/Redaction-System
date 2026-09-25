package com.redaction;

import com.redaction.detector.PIIDetectorEngine;
import com.redaction.model.PIIEntity;
import com.redaction.model.RedactionConfig;
import com.redaction.model.RedactionResult;
import com.redaction.redactor.RedactionService;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * Console-based entry point for the Personal Information Redaction System.
 * Provides an interactive menu to detect and redact PII from text input or files.
 *
 * Compile & Run:
 *   javac -d bin -sourcepath src (all .java files)
 *   java -cp bin com.redaction.ConsoleMain
 */
public class ConsoleMain {

    private static final String SEPARATOR = "════════════════════════════════════════════════════════════";
    private static final String THIN_SEP  = "────────────────────────────────────────────────────────────";

    private static final RedactionConfig config = new RedactionConfig();
    private static final Scanner scanner = new Scanner(System.in);

    // ──────────────────────────────────────────────────────────
    //  Entry Point
    // ──────────────────────────────────────────────────────────
    public static void main(String[] args) {
        printBanner();

        boolean running = true;
        while (running) {
            printMenu();
            String choice = prompt("Enter your choice").trim();

            switch (choice) {
                case "1" -> redactTextInteractive();
                case "2" -> redactFileInteractive();
                case "3" -> changeMaskStyle();
                case "4" -> manageCustomKeywords();
                case "5" -> showCurrentConfig();
                case "6" -> runDemoSample();
                case "0" -> {
                    System.out.println("\n  Goodbye! Stay safe. \uD83D\uDD12\n");
                    running = false;
                }
                default -> System.out.println("  [!] Invalid option. Please try again.\n");
            }
        }
    }

    // ──────────────────────────────────────────────────────────
    //  Banner & Menu
    // ──────────────────────────────────────────────────────────
    private static void printBanner() {
        System.out.println();
        System.out.println(SEPARATOR);
        System.out.println("   \uD83D\uDEE1\uFE0F  Personal Information Redaction System (Java 21)");
        System.out.println("   Console Mode — Detect & Redact PII from Text / Files");
        System.out.println(SEPARATOR);
        System.out.println();
    }

    private static void printMenu() {
        System.out.println(THIN_SEP);
        System.out.println("  MAIN MENU");
        System.out.println(THIN_SEP);
        System.out.println("  [1]  Redact Text (type or paste)");
        System.out.println("  [2]  Redact File (provide file path)");
        System.out.println("  [3]  Change Masking Style");
        System.out.println("  [4]  Manage Custom Keywords");
        System.out.println("  [5]  Show Current Configuration");
        System.out.println("  [6]  Run Demo Sample");
        System.out.println("  [0]  Exit");
        System.out.println(THIN_SEP);
    }

    // ──────────────────────────────────────────────────────────
    //  1. Redact Text (Interactive)
    // ──────────────────────────────────────────────────────────
    private static void redactTextInteractive() {
        System.out.println("\n  Enter / paste your text below.");
        System.out.println("  Type a blank line to finish input.\n");

        StringBuilder sb = new StringBuilder();
        while (true) {
            String line = scanner.nextLine();
            if (line.isEmpty()) break;
            if (sb.length() > 0) sb.append("\n");
            sb.append(line);
        }

        String text = sb.toString().trim();
        if (text.isEmpty()) {
            System.out.println("  [!] No text entered.\n");
            return;
        }

        processAndDisplay(text);
    }

    // ──────────────────────────────────────────────────────────
    //  2. Redact File
    // ──────────────────────────────────────────────────────────
    private static void redactFileInteractive() {
        String filePath = prompt("Enter file path (.txt)");
        Path path = Paths.get(filePath.trim());

        if (!Files.exists(path)) {
            System.out.println("  [!] File not found: " + path.toAbsolutePath());
            System.out.println();
            return;
        }

        try {
            String content = Files.readString(path, StandardCharsets.UTF_8);
            System.out.println("\n  File loaded: " + path.getFileName() + " (" + content.length() + " chars)\n");
            processAndDisplay(content);

            // Offer to save redacted output
            String save = prompt("Save redacted output to file? (y/n)").trim().toLowerCase();
            if ("y".equals(save) || "yes".equals(save)) {
                RedactionResult result = RedactionService.process(content, config);
                String outName = path.getFileName().toString().replace(".", "_redacted.");
                Path outPath = path.getParent() != null ? path.getParent().resolve(outName) : Paths.get(outName);
                Files.writeString(outPath, result.getRedactedText(), StandardCharsets.UTF_8);
                System.out.println("  [✓] Saved to: " + outPath.toAbsolutePath());
            }
            System.out.println();
        } catch (IOException e) {
            System.out.println("  [!] Error reading file: " + e.getMessage());
            System.out.println();
        }
    }

    // ──────────────────────────────────────────────────────────
    //  3. Change Masking Style
    // ──────────────────────────────────────────────────────────
    private static void changeMaskStyle() {
        System.out.println("\n  Available Masking Styles:");
        System.out.println("  [1]  STARS       — J*** D**, ***-**-8765");
        System.out.println("  [2]  REDACTED    — [REDACTED]");
        System.out.println("  [3]  CATEGORY    — [NAME], [PHONE], [EMAIL]");
        System.out.println("  [4]  BLACKOUT    — ████████");
        System.out.println("  [5]  PARTIAL     — a***@e****.com");
        System.out.println();

        String choice = prompt("Select style (1-5)").trim();
        String style = switch (choice) {
            case "1" -> "STARS";
            case "2" -> "REDACTED";
            case "3" -> "CATEGORY";
            case "4" -> "BLACKOUT";
            case "5" -> "PARTIAL";
            default  -> null;
        };

        if (style != null) {
            config.setMaskStyle(style);
            System.out.println("  [✓] Mask style set to: " + style + "\n");
        } else {
            System.out.println("  [!] Invalid selection.\n");
        }
    }

    // ──────────────────────────────────────────────────────────
    //  4. Manage Custom Keywords
    // ──────────────────────────────────────────────────────────
    private static void manageCustomKeywords() {
        System.out.println("\n  Current custom keywords: " +
                (config.getCustomKeywords().isEmpty() ? "(none)" : config.getCustomKeywords()));
        System.out.println("  [1]  Add keywords");
        System.out.println("  [2]  Clear all keywords");
        System.out.println();

        String choice = prompt("Select option").trim();
        if ("1".equals(choice)) {
            String keywords = prompt("Enter keywords (comma-separated)");
            for (String kw : keywords.split(",")) {
                String trimmed = kw.trim();
                if (!trimmed.isEmpty()) {
                    config.getCustomKeywords().add(trimmed);
                }
            }
            System.out.println("  [✓] Keywords updated: " + config.getCustomKeywords() + "\n");
        } else if ("2".equals(choice)) {
            config.getCustomKeywords().clear();
            System.out.println("  [✓] All custom keywords cleared.\n");
        } else {
            System.out.println("  [!] Invalid option.\n");
        }
    }

    // ──────────────────────────────────────────────────────────
    //  5. Show Current Config
    // ──────────────────────────────────────────────────────────
    private static void showCurrentConfig() {
        System.out.println("\n  " + THIN_SEP);
        System.out.println("  CURRENT CONFIGURATION");
        System.out.println("  " + THIN_SEP);
        System.out.println("  Mask Style       : " + config.getMaskStyle());
        System.out.println("  Sensitivity      : " + config.getSensitivity());
        System.out.println("  Categories       : " + config.getCategories());
        System.out.println("  Custom Keywords  : " + (config.getCustomKeywords().isEmpty() ? "(none)" : config.getCustomKeywords()));
        System.out.println("  Custom Regex     : " + (config.getCustomRegexPatterns().isEmpty() ? "(none)" : config.getCustomRegexPatterns()));
        System.out.println("  Whitelist Terms  : " + (config.getWhitelistTerms().isEmpty() ? "(none)" : config.getWhitelistTerms()));
        System.out.println("  " + THIN_SEP);
        System.out.println();
    }

    // ──────────────────────────────────────────────────────────
    //  6. Demo Sample
    // ──────────────────────────────────────────────────────────
    private static void runDemoSample() {
        String sample = """
                Name: Sairam Krishnan
                Email: sairam.dev@gmail.com
                Phone: +91-9876543210
                Aadhar: 2345 6789 0123
                SSN: 123-45-6789
                DOB: 1995-08-15
                Address: 42 MG Road Nagar, Bengaluru, KA 560001
                IP: 192.168.1.100
                Credit Card: 4539 1488 0343 6467
                Passport: AB1234567
                Account No: 12345678901234""";

        System.out.println("\n  Running demo with sample data...\n");
        processAndDisplay(sample);
    }

    // ──────────────────────────────────────────────────────────
    //  Core: Process text & display results
    // ──────────────────────────────────────────────────────────
    @SuppressWarnings("unchecked")
    private static void processAndDisplay(String text) {
        RedactionResult result = RedactionService.process(text, config);

        // ── Original Text ──
        System.out.println("  " + SEPARATOR);
        System.out.println("  ORIGINAL TEXT");
        System.out.println("  " + SEPARATOR);
        for (String line : text.split("\n")) {
            System.out.println("  " + line);
        }

        // ── Redacted Text ──
        System.out.println();
        System.out.println("  " + SEPARATOR);
        System.out.println("  REDACTED TEXT  (Mask: " + config.getMaskStyle() + ")");
        System.out.println("  " + SEPARATOR);
        for (String line : result.getRedactedText().split("\n")) {
            System.out.println("  " + line);
        }

        // ── Detected Entities Table ──
        List<PIIEntity> entities = result.getDetectedEntities();
        System.out.println();
        System.out.println("  " + SEPARATOR);
        System.out.println("  DETECTED PII ENTITIES  (" + entities.size() + " found)");
        System.out.println("  " + SEPARATOR);

        if (!entities.isEmpty()) {
            System.out.printf("  %-4s %-15s %-30s %-6s %s%n", "#", "CATEGORY", "VALUE", "CONF", "EXPLANATION");
            System.out.println("  " + THIN_SEP);
            int idx = 1;
            for (PIIEntity entity : entities) {
                String value = entity.getText();
                if (value.length() > 28) value = value.substring(0, 25) + "...";
                System.out.printf("  %-4d %-15s %-30s %-6.0f%% %s%n",
                        idx++,
                        entity.getCategory(),
                        value,
                        entity.getConfidence() * 100,
                        entity.getExplanation());
            }
        } else {
            System.out.println("  No PII entities detected.");
        }

        // ── Statistics ──
        Map<String, Object> stats = result.getStats();
        System.out.println();
        System.out.println("  " + THIN_SEP);
        System.out.println("  STATISTICS");
        System.out.println("  " + THIN_SEP);
        System.out.println("  Total Detected   : " + stats.getOrDefault("totalDetected", 0));
        System.out.println("  Total Redacted   : " + stats.getOrDefault("totalRedacted", 0));
        System.out.println("  Processing Time  : " + stats.getOrDefault("processingTimeMs", 0) + " ms");

        Object breakdown = stats.get("categoryBreakdown");
        if (breakdown instanceof Map) {
            Map<String, Integer> catMap = (Map<String, Integer>) breakdown;
            if (!catMap.isEmpty()) {
                System.out.println("  Category Breakdown:");
                for (Map.Entry<String, Integer> entry : catMap.entrySet()) {
                    System.out.println("    • " + entry.getKey() + ": " + entry.getValue());
                }
            }
        }
        System.out.println("  " + THIN_SEP);
        System.out.println();
    }

    // ──────────────────────────────────────────────────────────
    //  Utility
    // ──────────────────────────────────────────────────────────
    private static String prompt(String message) {
        System.out.print("  » " + message + ": ");
        return scanner.nextLine();
    }
}
