# Security & Privacy Architecture

## 1. Implemented Application Security Controls

- **Bounded Request Reading:** `HttpSecurity.readBoundedBody` enforces hard byte limits (`MAX_TEXT_BODY_BYTES`, `MAX_UPLOAD_BYTES`, `MAX_EXPORT_BYTES`) during stream reads and rejects oversized payloads immediately with `413 Payload Too Large`.
- **Strict JSON & Multipart Parsing:** Hand-rolled `indexOf`/brace-counting JSON parsing was replaced by a strict RFC 8259 recursive-descent parser (`JsonUtil.parseObjectStrict`) with max nesting depth (`32`). All JSON serialization escapes keys/values via `JsonUtil.escapeJson`.
- **Document & Zip-Bomb Validation (`DocumentParser`):**
  - Extension allow-list: `.txt`, `.csv`, `.json`, `.pdf`, `.docx`.
  - Magic-byte checks: `%PDF-` for PDF; `PK\x03\x04` and mandatory `word/document.xml` for DOCX; NUL-byte rejection and strict UTF-8 decoding for text uploads.
  - Zip-bomb limits: `MAX_DOCX_UNCOMPRESSED_BYTES` (10 MB default) and `MAX_DOCX_ENTRIES` (500 default); bounded `FlateDecode` inflation (4 MB/stream).
- **Path Traversal Prevention (`StaticFileHandler`):** Rejects `..`, backslashes, NUL bytes, and validates normalized paths stay within `static/`, with fallback to bundled classpath resources inside the JAR.
- **Security Headers & Strict CORS:**
  - Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Content-Security-Policy`, and `Strict-Transport-Security` (when HTTPS/production).
  - All `/api/*` responses set `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Pragma: no-cache`.
  - Wildcard CORS (`*`) was removed; `Access-Control-Allow-Origin` is emitted only for same-host or explicitly configured `ALLOWED_ORIGINS`.
- **Abuse & Availability Protections:**
  - Per-IP sliding-window rate limiting (`RATE_LIMIT_PER_MINUTE`, HTTP `429` + `Retry-After`).
  - Concurrent request semaphore (`MAX_CONCURRENT_REQUESTS`, HTTP `503` when saturated).
  - HTTP request/response timeouts (`REQUEST_TIMEOUT_SECONDS`) and graceful shutdown hook (`server.stop`).
- **Container Hardening:** Multi-stage Docker build, JRE-only runtime (`eclipse-temurin:21-jre-alpine`), non-root `appuser`, no source files in final image, `read_only: true` + `cap_drop: ALL` in `docker-compose.yml`.

---

## 2. PII Privacy Guarantees & Honest Limitations

### What the Application Guarantees
1. **No Raw PII in Application Logs:** `PrivacyLogger` logs request IDs, HTTP methods, sanitized route paths, status codes, scan IDs, entity counts, and durations only. Raw input text, uploaded documents, detected PII values, and user regex patterns are never logged.
2. **No Application Disk Persistence:** Uploaded files and request payloads are processed in RAM (`byte[]` / `String`) and never written to disk by the application. `ScanHistory` retains only metadata counts and category breakdowns (max 100 entries in RAM).
3. **No Third-Party AI/API Calls:** All PII detection, validation, redaction, and PDF export run locally inside the JVM without outbound API calls.
4. **Sanitized Error Responses:** Exceptions map to safe HTTP error messages (`400`, `405`, `413`, `415`, `429`, `500`) without echoing user input or stack traces.
5. **Client-Side XSS Escaping:** UI rendering in `static/js/app.js` escapes dynamic strings via `esc(...)` before DOM insertion.

### Honest Infrastructure & JVM Memory Caveats (Why "Zero Persistence" Has Boundaries)
Do **not** treat in-memory processing as cryptographic erasure across the entire OS/cloud stack:
- **JVM Heap & String Immutability:** Java `String` and `byte[]` objects remain in JVM heap memory until garbage collected. Under memory pressure or crash, uncollected heap contents could persist until overwritten.
- **JVM Crash Dumps & Heap Dumps:** On `OutOfMemoryError` or `SIGSEGV`, JVM flags like `-XX:+HeapDumpOnOutOfMemoryError` or OS core dumps (`ulimit -c`) could write heap memory to disk. Keep core dumps disabled (`ulimit -c 0`) and never enable heap dumps in production.
- **OS Swap / Paging:** Unless swap is disabled or encrypted on the host OS, virtual memory pages containing request buffers may be paged to disk by the kernel.
- **Cloud / Reverse Proxy / Edge Logs:** Cloud load balancers (Render, Vercel, Cloudflare, Nginx) log HTTP metadata (IP, path, status, headers) outside the JVM. Ensure proxy request-body logging is disabled.
- **Google Fonts Request:** `static/index.html` loads `Inter` from `https://fonts.googleapis.com` in the user's browser (no PII is transmitted, though browser IP/referrer policies apply).
