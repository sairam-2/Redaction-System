package com.redaction.exporter;

import com.redaction.util.PrivacyLogger;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class PdfExporter {

    public static byte[] generatePdf(String text) {
        if (text == null) text = "";

        List<String> lines = wrapText(text, 80);
        int linesPerPage = 45;
        List<List<String>> pages = new ArrayList<>();

        for (int i = 0; i < lines.size(); i += linesPerPage) {
            pages.add(lines.subList(i, Math.min(i + linesPerPage, lines.size())));
        }

        if (pages.isEmpty()) {
            List<String> emptyList = new ArrayList<>();
            emptyList.add("(No content)");
            pages.add(emptyList);
        }

        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            List<Long> xrefOffsets = new ArrayList<>();

            // Header
            write(out, "%PDF-1.4\n%\u00e2\u00e3\u00cf\u00d3\n");

            // Obj 1: Catalog
            xrefOffsets.add((long) out.size());
            write(out, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

            // Obj 2: Pages tree placeholder
            long pagesObjOffset = out.size();
            xrefOffsets.add(pagesObjOffset);

            int pageCount = pages.size();
            int fontObjNum = 3 + (pageCount * 2);

            StringBuilder kids = new StringBuilder();
            for (int i = 0; i < pageCount; i++) {
                int pageObjNum = 3 + (i * 2);
                kids.append(pageObjNum).append(" 0 R ");
            }

            write(out, "2 0 obj\n<< /Type /Pages /Kids [ " + kids + "] /Count " + pageCount + " >>\nendobj\n");

            // Pages and Streams
            for (int p = 0; p < pageCount; p++) {
                int pageObjNum = 3 + (p * 2);
                int streamObjNum = pageObjNum + 1;
                List<String> pageLines = pages.get(p);

                // Stream content
                ByteArrayOutputStream streamBytes = new ByteArrayOutputStream();
                write(streamBytes, "BT\n");
                write(streamBytes, "/F1 10 Tf\n");
                write(streamBytes, "14 TL\n");
                write(streamBytes, "50 740 Td\n");

                // Title header on first page
                if (p == 0) {
                    write(streamBytes, "/F1 14 Tf\n");
                    write(streamBytes, "(SS PII REDACTION SYSTEM - DOCUMENT REPORT) Tj\n");
                    write(streamBytes, "T*\n");
                    write(streamBytes, "/F1 10 Tf\n");
                    write(streamBytes, "(--------------------------------------------------------------------------------) Tj\n");
                    write(streamBytes, "T*\n");
                }

                for (String line : pageLines) {
                    String escaped = escapePdfString(line);
                    write(streamBytes, "(" + escaped + ") Tj\n");
                    write(streamBytes, "T*\n");
                }

                // Footer page number
                write(streamBytes, "T*\n");
                write(streamBytes, "(" + String.format("--- Page %d of %d ---", p + 1, pageCount) + ") Tj\n");
                write(streamBytes, "ET\n");

                byte[] streamContent = streamBytes.toByteArray();

                // Write Page Obj
                xrefOffsets.add((long) out.size());
                write(out, pageObjNum + " 0 obj\n");
                write(out, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 " + fontObjNum + " 0 R >> >> /Contents " + streamObjNum + " 0 R >>\n");
                write(out, "endobj\n");

                // Write Stream Obj
                xrefOffsets.add((long) out.size());
                write(out, streamObjNum + " 0 obj\n");
                write(out, "<< /Length " + streamContent.length + " >>\nstream\n");
                out.write(streamContent);
                write(out, "\nendstream\nendobj\n");
            }

            // Write Font Obj
            xrefOffsets.add((long) out.size());
            write(out, fontObjNum + " 0 obj\n");
            write(out, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n");

            // Xref table
            long startxref = out.size();
            int totalObjs = xrefOffsets.size() + 1;

            write(out, "xref\n");
            write(out, "0 " + totalObjs + "\n");
            write(out, "0000000000 65535 f \n");

            for (Long offset : xrefOffsets) {
                write(out, String.format("%010d 00000 n \n", offset));
            }

            // Trailer
            write(out, "trailer\n");
            write(out, "<< /Size " + totalObjs + " /Root 1 0 R >>\n");
            write(out, "startxref\n");
            write(out, startxref + "\n");
            write(out, "%%EOF\n");

            return out.toByteArray();
        } catch (Exception e) {
            PrivacyLogger.logWarning("PdfExporter", "PDF_GENERATION_FAILED");
            throw new IllegalStateException("Failed to generate PDF document.");
        }
    }

    private static List<String> wrapText(String text, int maxCharsPerLine) {
        List<String> result = new ArrayList<>();
        String[] lines = text.split("\r?\n");

        for (String rawLine : lines) {
            if (rawLine.length() <= maxCharsPerLine) {
                result.add(rawLine);
            } else {
                int start = 0;
                while (start < rawLine.length()) {
                    int end = Math.min(start + maxCharsPerLine, rawLine.length());
                    if (end < rawLine.length()) {
                        int lastSpace = rawLine.lastIndexOf(' ', end);
                        if (lastSpace > start) {
                            end = lastSpace;
                        }
                    }
                    result.add(rawLine.substring(start, end).trim());
                    start = end;
                    while (start < rawLine.length() && rawLine.charAt(start) == ' ') {
                        start++;
                    }
                }
            }
        }
        return result;
    }

    private static String escapePdfString(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c == '(') sb.append("\\(");
            else if (c == ')') sb.append("\\)");
            else if (c == '\\') sb.append("\\\\");
            else if (c >= 32 && c <= 126) sb.append(c);
            else sb.append(' ');
        }
        return sb.toString();
    }

    private static void write(ByteArrayOutputStream out, String str) throws Exception {
        out.write(str.getBytes(StandardCharsets.ISO_8859_1));
    }
}
