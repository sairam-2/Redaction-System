package com.redaction.parser;

import com.redaction.util.PrivacyLogger;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * In-memory document parser with extension allow-listing, magic-byte validation,
 * zip-bomb limits, and strict rejection of malformed documents.
 */
public class DocumentParser {

    public static final Set<String> ALLOWED_EXTENSIONS = Set.of(".txt", ".csv", ".json", ".pdf", ".docx");
    private static final int DEFAULT_MAX_UNCOMPRESSED_BYTES = 10_485_760; // 10 MB
    private static final int DEFAULT_MAX_ZIP_ENTRIES = 500;
    private static final int MAX_PDF_STREAM_BYTES = 4_194_304; // 4 MB per stream

    public static String extractText(byte[] fileBytes, String filename) {
        return extractText(fileBytes, filename, DEFAULT_MAX_UNCOMPRESSED_BYTES, DEFAULT_MAX_ZIP_ENTRIES);
    }

    public static String extractText(byte[] fileBytes, String filename, int maxUncompressedBytes, int maxZipEntries) {
        if (fileBytes == null || fileBytes.length == 0) {
            throw new DocumentParseException("Uploaded file is empty.");
        }

        String ext = extractAllowedExtension(filename);
        return switch (ext) {
            case ".docx" -> parseDocx(fileBytes, maxUncompressedBytes, maxZipEntries);
            case ".pdf" -> parsePdf(fileBytes, maxUncompressedBytes);
            case ".txt", ".csv", ".json" -> parsePlainTextStrict(fileBytes);
            default -> throw new DocumentParseException("Unsupported file type.");
        };
    }

    public static String extractAllowedExtension(String filename) {
        if (filename == null || filename.isBlank()) {
            throw new DocumentParseException("Missing filename.");
        }
        String lower = filename.trim().toLowerCase(Locale.ROOT);
        for (String ext : ALLOWED_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                return ext;
            }
        }
        throw new DocumentParseException("Unsupported file extension. Allowed: .txt, .pdf, .docx, .csv, .json");
    }

    private static String parseDocx(byte[] bytes, int maxUncompressedBytes, int maxZipEntries) {
        // DOCX must start with ZIP local file header PK\x03\x04
        if (bytes.length < 4 || bytes[0] != 0x50 || bytes[1] != 0x4B || bytes[2] != 0x03 || bytes[3] != 0x04) {
            throw new DocumentParseException("Invalid or corrupted DOCX file header.");
        }

        StringBuilder extracted = new StringBuilder();
        boolean foundDocumentXml = false;
        int entryCount = 0;
        long totalUncompressed = 0;

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(bytes))) {
            ZipEntry entry;
            byte[] buffer = new byte[4096];

            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > maxZipEntries) {
                    throw new DocumentParseException("DOCX archive exceeds maximum entry count.");
                }

                String name = entry.getName();
                if (name != null && name.contains("..")) {
                    throw new DocumentParseException("Invalid ZIP entry path inside DOCX.");
                }

                if ("word/document.xml".equals(name) || (name != null && name.matches("word/(header|footer)\\d+\\.xml"))) {
                    if ("word/document.xml".equals(name)) {
                        foundDocumentXml = true;
                    }
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    int len;
                    while ((len = zis.read(buffer)) > 0) {
                        totalUncompressed += len;
                        if (totalUncompressed > maxUncompressedBytes) {
                            throw new DocumentParseException("DOCX uncompressed content exceeds safety limit.");
                        }
                        baos.write(buffer, 0, len);
                    }
                    String xml = baos.toString(StandardCharsets.UTF_8);
                    String textPart = extractTextFromDocxXml(xml);
                    if (!textPart.isEmpty()) {
                        if (extracted.length() > 0) extracted.append("\n");
                        extracted.append(textPart);
                    }
                }
            }
        } catch (DocumentParseException e) {
            throw e;
        } catch (Exception e) {
            PrivacyLogger.logWarning("DocumentParser", "DOCX_PARSE_FAILED");
            throw new DocumentParseException("Corrupted or unreadable DOCX file.");
        }

        if (!foundDocumentXml) {
            throw new DocumentParseException("Invalid DOCX structure: missing word/document.xml.");
        }
        return extracted.toString();
    }

    private static String extractTextFromDocxXml(String xml) {
        if (xml == null || xml.isEmpty()) return "";
        String formatted = xml.replaceAll("</w:p>", "\n")
                              .replaceAll("<w:br\\s*/?>", "\n")
                              .replaceAll("</w:tr>", "\n")
                              .replaceAll("</w:tc>", " ");
        String stripped = formatted.replaceAll("<[^>]+>", "");
        return decodeXmlEntities(stripped).trim();
    }

    private static String parsePdf(byte[] bytes, int maxUncompressedBytes) {
        String raw = new String(bytes, StandardCharsets.ISO_8859_1);
        if (!raw.startsWith("%PDF-")) {
            throw new DocumentParseException("Invalid or corrupted PDF file header.");
        }
        if (!raw.contains("obj") && !raw.contains("%%EOF")) {
            throw new DocumentParseException("Corrupted PDF document structure.");
        }

        StringBuilder text = new StringBuilder();
        extractPdfTextOperators(raw, text);

        // Also inspect compressed FlateDecode streams safely within memory limits
        int totalDecompressed = 0;
        Pattern streamPattern = Pattern.compile("stream\\r?\\n(.*?)\\r?\\n?endstream", Pattern.DOTALL);
        Matcher streamMatcher = streamPattern.matcher(raw);
        while (streamMatcher.find()) {
            int start = streamMatcher.start(1);
            int end = streamMatcher.end(1);
            int len = end - start;
            if (len <= 0 || len > MAX_PDF_STREAM_BYTES) continue;

            byte[] streamSlice = new byte[len];
            System.arraycopy(bytes, start, streamSlice, 0, len);
            try (InflaterInputStream iis = new InflaterInputStream(new ByteArrayInputStream(streamSlice));
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = iis.read(buf)) > 0) {
                    totalDecompressed += n;
                    if (totalDecompressed > maxUncompressedBytes) {
                        throw new DocumentParseException("PDF stream expansion exceeds safety limit.");
                    }
                    out.write(buf, 0, n);
                }
                String inflated = out.toString(StandardCharsets.ISO_8859_1);
                extractPdfTextOperators(inflated, text);
            } catch (DocumentParseException e) {
                throw e;
            } catch (Exception ignored) {
                // Stream may use non-Flate encoding or be image data; ignore non-deflate streams
            }
        }

        return text.toString().trim();
    }

    private static void extractPdfTextOperators(String content, StringBuilder out) {
        Pattern btEtPattern = Pattern.compile("BT(.*?)ET", Pattern.DOTALL);
        Matcher matcher = btEtPattern.matcher(content);
        Pattern textPattern = Pattern.compile("\\(((?:[^\\\\)]|\\\\.)*)\\)\\s*T[jJ]");

        while (matcher.find()) {
            String block = matcher.group(1);
            Matcher textMatcher = textPattern.matcher(block);
            boolean appended = false;
            while (textMatcher.find()) {
                String snippet = textMatcher.group(1)
                        .replace("\\(", "(")
                        .replace("\\)", ")")
                        .replace("\\\\", "\\");
                out.append(snippet).append(" ");
                appended = true;
            }
            if (appended) {
                out.append("\n");
            }
        }
    }

    private static String parsePlainTextStrict(byte[] bytes) {
        for (byte b : bytes) {
            if (b == 0) {
                throw new DocumentParseException("Binary data is not allowed in plain-text document uploads.");
            }
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
        } catch (CharacterCodingException e) {
            throw new DocumentParseException("Invalid UTF-8 encoding in text document.");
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

    public static final class DocumentParseException extends RuntimeException {
        public DocumentParseException(String message) {
            super(message);
        }
    }
}
