# 🛡️ Personal Information Redaction System (Java 21)

A production-hardened, privacy-first web application built with **Java 21 LTS** to detect, analyze, highlight, and redact Personally Identifiable Information (PII) from text, structured forms, and uploaded documents (`.txt`, `.pdf`, `.docx`, `.csv`, `.json`).

---

## Architecture Overview

```text
Client Browser / API Caller
        │  HTTPS (TLS terminated at Render / Vercel / Nginx)
        ▼
Java 21 HttpServer (Virtual Threads + Rate Limiter + Security Headers + Bounded Body Reader)
        ├── GET  /                     -> StaticFileHandler (Filesystem + JAR Classpath)
        ├── GET  /health               -> Health & uptime check
        ├── GET  /api/config/categories-> Supported PII category metadata
        ├── POST /api/redact/text      -> Strict JSON -> PIIDetectorEngine -> RedactionService -> RiskAnalyzer
        ├── POST /api/redact/file      -> Multipart -> DocumentParser (Magic bytes + Zip-bomb guard) -> RedactionService
        ├── POST /api/redact/export    -> Generates redacted .txt / .json / .pdf in memory
        └── POST /api/{form,webform,risk,report}/* -> Form protection & security reports
```

- **Zero external runtime dependencies** (pure JDK 21 HTTP server, regex/validator engine, ZIP/Deflate parsing, PDF 1.4 writer, and RFC 8259 JSON parser).
- **JUnit 5** (`test` scope) for automated unit and HTTP integration testing.
- **In-memory ephemeral processing**: no database or disk storage of user documents or raw PII.

---

## Local Development Setup

### Prerequisites
- **Java 21 JDK** (`java -version`)
- **Apache Maven 3.8+** (`mvn -version`)

### Build, Test & Run with Maven
```bash
# Compile, run unit + integration tests, and build target/pii-redaction-system-1.0.0.jar
mvn clean test package

# Start the web server (default port 8080)
java -jar target/pii-redaction-system-1.0.0.jar
```

### Legacy Manual / Windows Script Execution
```powershell
# Interactive console mode
java -cp bin com.redaction.ConsoleMain

# Or Windows build & launch script
build.bat
```

Access the UI at `http://localhost:8080` and health check at `http://localhost:8080/health`.

---

## Docker Instructions

```bash
# Build minimal multi-stage non-root image
docker build -t pii-redaction-system:1.0.0 .

# Run with hardened security flags (read-only rootfs, dropped capabilities, memory cap)
docker compose up --build -d
```

---

## Deployment

- **Vercel Container Runtime:** See [vercel/DEPLOY_VERCEL.md](vercel/DEPLOY_VERCEL.md) (`vercel.json` and `Dockerfile` are ready at the repository root).
- **Render / Railway / Fly.io / VPS + Nginx:** See [DEPLOYMENT.md](DEPLOYMENT.md) (`render.yaml` and Nginx TLS config included).
- **CI/CD:** [.github/workflows/ci-cd.yml](.github/workflows/ci-cd.yml) runs `mvn clean verify`, JAR startup verification, Docker build, Trivy vulnerability scanning, and automated production deployment.

---

## Environment Variables

Copy [.env.example](.env.example) for configuration options:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | Bind address |
| `PORT` | `8080` | Listening HTTP port |
| `APP_ENV` | `production` | Environment mode (`production` enables HSTS) |
| `ALLOWED_ORIGINS` | *(empty)* | Comma-separated CORS origins (empty = same-origin only) |
| `MAX_TEXT_BODY_BYTES` | `1048576` | Max JSON request size (1 MB) |
| `MAX_UPLOAD_BYTES` | `5242880` | Max file upload size (5 MB; use `4194304` on Vercel) |
| `MAX_EXPORT_BYTES` | `2097152` | Max export payload size (2 MB) |
| `MAX_DOCX_UNCOMPRESSED_BYTES` | `10485760` | Zip-bomb decompression limit (10 MB) |
| `RATE_LIMIT_PER_MINUTE` | `120` | Per-IP API request limit per minute |
| `REQUEST_TIMEOUT_SECONDS` | `30` | HTTP request/response timeout |

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the web application UI |
| `GET` | `/health` | Health check (`200 OK` / `503` during shutdown) |
| `GET` | `/api/config/categories` | Returns supported PII category metadata |
| `POST` | `/api/redact/text` | Detects and redacts PII in JSON `{ "text": "...", "config": {...} }` |
| `POST` | `/api/redact/file` | Extracts and redacts `.txt`, `.pdf`, `.docx`, `.csv`, `.json` (`multipart/form-data`) |
| `POST` | `/api/redact/export` | Exports redacted text as `.txt`, `.json`, or `.pdf` |
| `POST` | `/api/form/protect` | Scans and protects structured form fields |
| `POST` | `/api/form/submit` | Accepts pre-redacted form fields only |
| `POST` | `/api/webform/protect` | Web form protection endpoint |
| `POST` | `/api/risk/analyze` | Analyzes risk score and recommendations |
| `POST` | `/api/report/generate` | Generates a sanitized security report |
| `GET` | `/api/dashboard/stats` | Returns aggregate non-PII scan statistics |
| `GET` | `/api/scan/history` | Returns recent non-PII scan metadata |

---

## Security & Rollback

- Security architecture and honest JVM/OS privacy boundaries: [SECURITY.md](SECURITY.md)
- Troubleshooting and rollback instructions: [DEPLOYMENT.md](DEPLOYMENT.md)
