package com.redaction.parser;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class DocumentParser {

    public static String extractText(byte[] fileBytes, String filename) {
        if (fileBytes == null || fileBytes.length == 0) {
            return "";
        }

        String lowerName = (filename != null ? filename.toLowerCase() : "");

        if (lowerName.endsWith(".docx")) {
            return parseDocx(fileBytes);
        } else if (lowerName.endsWith(".pdf")) {
            return parsePdf(fileBytes);
        } else {
            return parsePlainText(fileBytes);
        }
    }

    private static String parseDocx(byte[] bytes) {
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(bytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if ("word/document.xml".equals(entry.getName())) {
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    byte[] buffer = new byte[4096];
                    int len;
                    while ((len = zis.read(buffer)) > 0) {
                        baos.write(buffer, 0, len);
                    }
                    String xml = baos.toString(StandardCharsets.UTF_8);
                    return extractTextFromDocxXml(xml);
                }
            }
        } catch (Exception e) {
            System.err.println("Error parsing DOCX file: " + e.getMessage());
        }
        return parsePlainText(bytes);
    }

    private static String extractTextFromDocxXml(String xml) {
        if (xml == null) return "";
        // Replace paragraph breaks with newlines
        String formatted = xml.replaceAll("</w:p>", "\n")
                              .replaceAll("<w:br/>", "\n")
                              .replaceAll("</w:tr>", "\n");
        // Strip XML tags
        String stripped = formatted.replaceAll("<[^>]+>", "");
        // Decode XML entities
        return decodeXmlEntities(stripped).trim();
    }

    private static String parsePdf(byte[] bytes) {
        try {
            String raw = new String(bytes, StandardCharsets.ISO_8859_1);
            StringBuilder text = new StringBuilder();

            // Match text blocks between BT and ET tags
            Pattern btEtPattern = Pattern.compile("BT(.*?)ET", Pattern.DOTALL);
            Matcher matcher = btEtPattern.matcher(raw);

            while (matcher.find()) {
                String block = matcher.group(1);
                // Match text inside parentheses (text) Tj or (text) TJ
                Pattern textPattern = Pattern.compile("\\(((?:[^\\\\)]|\\\\.)*)\\)\\s*T[jJ]");
                Matcher textMatcher = textPattern.matcher(block);
                while (textMatcher.find()) {
                    String snippet = textMatcher.group(1)
                            .replace("\\(", "(")
                            .replace("\\)", ")")
                            .replace("\\\\", "\\");
                    text.append(snippet).append(" ");
                }
                text.append("\n");
            }

            String extracted = text.toString().trim();
            if (!extracted.isEmpty()) {
                return extracted;
            }
        } catch (Exception e) {
            System.err.println("Error parsing PDF text stream: " + e.getMessage());
        }

        return parsePlainText(bytes);
    }

    private static String parsePlainText(byte[] bytes) {
        try {
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return new String(bytes, StandardCharsets.ISO_8859_1);
        }
    }

    private static String decodeXmlEntities(String str) {
        if (str == null) return "";
        return str.replace("&amp;", "&")
                  .replace("&lt;", "<")
                  .replace("&gt;", ">")
                  .replace("&quot;", "\"")
                  .replace("&apos;", "'");
    }
}
