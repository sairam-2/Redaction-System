# 🛡️ Personal Information Redaction System (Java 21)

A high-performance, privacy-first web application built with **Java 21 LTS** designed to automatically detect, highlight, and redact Personally Identifiable Information (PII) from user text and document uploads.

---

## 🌟 Key Features

- **10+ PII Categories Supported**:
  - 👤 **Person Names**: Honorific titles (`Dr.`, `Mr.`, `Ms.`) and contextual fields (`Name:`, `Patient:`, `Client:`).
  - 📞 **Phone Numbers**: E.164 and international/US format matchers.
  - ✉️ **Email Addresses**: Standard RFC 5322 regex.
  - 🏠 **Physical Addresses**: Street, Avenue, Boulevard, Suite/Apt, and ZIP code pattern matchers.
  - 🪪 **Social Security Numbers (SSN)**: Regex + SSN range validation (excluding invalid `000-XX-XXXX` and `666-XX-XXXX` ranges).
  - 🏦 **Bank Account & IBAN**: IBAN Modulo-97 checksum validator + contextual account number extraction.
  - 💳 **Credit / Debit Cards**: 13–19 digit patterns validated via the **Luhn Algorithm (Mod 10)**.
  - 🎂 **Dates of Birth**: Explicit DOB contexts (`DOB:`, `Born:`, `Birthdate:`) and standard ISO date formats.
  - 🌐 **IP Addresses**: Validated IPv4 octet bounds (0–255) & IPv6 format verification.
  - 🛂 **Government ID / Passport**: Passport & Driver License pattern matchers.
  - ⚙️ **Custom Keywords & Regex**: User-defined sensitive terms and custom regex patterns.

- **Masking & Customization Options**:
  - `[REDACTED]` (Default placeholder)
  - `[CATEGORY]` (e.g. `[NAME]`, `[PHONE]`, `[EMAIL]`, `[SSN]`)
  - `████████` (Character blackout blocks)
  - Partial Masking (e.g. `J*** D**`, `a***@e****.com`, `***-**-8765`)

- **Interactive Glassmorphic Dark UI**:
  - **Visual Entity Highlighter**: Color-coded badges with hover metadata and click-to-toggle override (keep/redact).
  - **Side-by-Side Diff Viewer**: Compare original text and redacted output side-by-side.
  - **Document Upload Dropzone**: Supports `.txt`, `.pdf`, `.docx`, `.csv`, `.json`.
  - **Multi-format Exporters**: Download redacted files as `.txt`, `.json`, or `.pdf`.

---

## 🔒 Security & Privacy Architecture

1. **Zero Persistent Storage**: Files and text payloads are processed ephemerally in volatile RAM and purged immediately after request execution.
2. **Sanitized Server Logs**: Zero raw text or detected PII values are printed to server logs.
3. **XSS Prevention**: HTML escaping on all client-side highlight renderings.

---

## 🚀 Getting Started & Running

### Requirements
- **Java 21 JDK** or newer installed.

### Quick Start

Run the automated build and launch script on Windows:

```cmd
build.bat
```

Or manually compile and run using PowerShell / Command Prompt:

```powershell
# 1. Compile Java source files
if (-not (Test-Path bin)) { New-Item -ItemType Directory -Path bin }
javac -d bin -sourcepath src (Get-ChildItem -Path src -Filter *.java -Recurse | Select-Object -ExpandProperty FullName)

# 2. Run Unit Tests
javac -d bin -cp bin tests/com/redaction/PIIDetectorTest.java
java -cp bin com.redaction.PIIDetectorTest

# 3. Launch Web Server
java -cp bin com.redaction.Main
```

Access the application in your browser at:  
👉 **`http://localhost:8080`**

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves main Glassmorphic Dark Web UI |
| `GET` | `/api/config/categories` | Returns supported PII category metadata |
| `POST` | `/api/redact/text` | Processes raw text PII detection and redaction |
| `POST` | `/api/redact/file` | Processes document text redaction |
| `POST` | `/api/redact/export` | Generates downloadable redacted `.txt`, `.json`, or `.pdf` files |
| `GET` | `/health` | Server health check endpoint |

---

## 🧪 Unit Test Suite

Run the unit test suite to verify detection logic and Luhn/SSN/IP validation:

```powershell
java -cp bin com.redaction.PIIDetectorTest
```
