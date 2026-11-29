# Deployment Guide — Personal Information Redaction System (Java 21)

## 1. Platform Evaluation (Phase 5)

| Platform | Java 21 Support | Cost / Tier Notes | Deployment Simplicity | HTTPS & TLS | Upload Limits | Privacy & State Reliability |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Render (Recommended for full features)** | Native via `Dockerfile` | Starter (\$7/mo) recommended; free tier spins down & lacks guaranteed SLA | GitHub + `render.yaml` auto-deploy | Automatic managed TLS + HTTP→HTTPS redirect | Standard HTTP body (supports >5 MB easily) | Persistent container keeps `ScanHistory` intact; no disk persistence required |
| **Vercel (Container Runtime)** | Via `Dockerfile` + `vercel.json` (`"framework": "container"`) | Hobby (free) / Pro (\$20/mo); Active CPU billing | Very simple via GitHub or `vercel --prod` | Automatic managed TLS + HTTP→HTTPS redirect | **4.5 MB edge cap** on default plans (`413` above 4.5 MB) | Scales to zero when idle (resets in-memory `ScanHistory` & adds ~1–3s JVM cold start) |
| **Railway** | Native via `Dockerfile` | Usage-based (\$5+ credit/plan) | Very simple GitHub Docker deploy | Automatic TLS | No 4.5 MB edge cap | Persistent container uptime |
| **Fly.io** | Native via `Dockerfile` | Pay-as-you-go micro-VMs | CLI (`fly launch` / `fly deploy`) | Automatic Anycast TLS | Configurable | Persistent VM; strong regional placement |
| **VPS + Docker + Nginx** | Full Docker / JVM control | \$4–\$12/mo (Hetzner/DO/Lightsail) | Moderate (manual OS, TLS, firewall setup) | Certbot / Let's Encrypt | Fully configurable (`client_max_body_size`) | Maximum privacy control (dedicated host, encrypted swap/RAM control) |
| **AWS (ECS Fargate / App Runner)** | Full container support | Higher baseline cost + IAM/VPC overhead | Complex (IAM, ECR, ALB, ACM) | ACM + ALB | Configurable up to ALB limits | Enterprise-grade VPC isolation & compliance |

### Recommended Choice
- **Primary Recommendation: Render** (`render.yaml` included) for full-featured production hosting without Vercel's 4.5 MB upload limit or scale-to-zero history resets. Do **not** rely on free tiers for sensitive production PII workloads; use a paid persistent tier (or a hardened private VPS) with memory isolation.
- **Vercel Container Runtime** (`vercel.json` + `vercel/` folder included) is also fully configured if you prefer deploying directly on Vercel for text redaction and uploads under 4.5 MB.

---

## 2. Deploy to Vercel (Step-by-Step)

See [vercel/DEPLOY_VERCEL.md](vercel/DEPLOY_VERCEL.md) for full details. Quick summary:

1. Push this repository to GitHub (`main` branch).
2. Open [https://vercel.com/new](https://vercel.com/new) and import your repository.
3. Keep Root Directory as `./` (root already has `vercel.json` and `Dockerfile`).
4. Set environment variables:
   - `APP_ENV=production`
   - `MAX_UPLOAD_BYTES=4194304`
   - `RATE_LIMIT_PER_MINUTE=120`
   - `TRUST_PROXY_HEADERS=true`
5. Click **Deploy**.

Or via CLI (requires Node.js):
```bash
npm install -g vercel
vercel login
vercel --prod
```

---

## 3. Deploy to Render (Step-by-Step)

1. Push this repository to GitHub.
2. Open [https://dashboard.render.com](https://dashboard.render.com) → **New +** → **Blueprint** (or **Web Service**).
3. Select the repository; Render automatically reads `render.yaml` and `Dockerfile`.
4. Choose at least the **Starter** plan (avoid free spin-down for production workloads).
5. Verify `/health` returns HTTP `200`.

---

## 4. Production Build & Docker Commands

### Local Maven Build & Run
```bash
mvn clean test package
java -jar target/pii-redaction-system-1.0.0.jar
```

### Docker Build & Hardened Run
```bash
docker build -t pii-redaction-system:1.0.0 .
docker run --rm -p 8080:8080 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  --memory=512m --cpus=1.0 \
  --env-file .env.example \
  pii-redaction-system:1.0.0
```
Or via Docker Compose:
```bash
docker compose up --build -d
```

---

## 5. Domain, HTTPS & Nginx Reverse Proxy (VPS / Custom Domain)

If self-hosting on a VPS, **never** expose port `8080` directly to the internet. Bind the container to `127.0.0.1:8080` and terminate TLS in Nginx with Let's Encrypt (`certbot`):

```nginx
server {
    listen 80;
    server_name redaction.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name redaction.example.com;

    ssl_certificate     /etc/letsencrypt/live/redaction.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/redaction.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    client_max_body_size 6m;

    # Disable access logging of sensitive endpoints or ensure no body logging
    access_log off;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 35s;
        proxy_send_timeout 35s;
    }
}
```

On Render and Vercel, TLS certificates, HTTP→HTTPS redirection, and edge termination are managed automatically.

---

## 6. Environment Variables

See `.env.example` for all supported variables:
- `HOST` (default `0.0.0.0`)
- `PORT` (default `8080`)
- `APP_ENV` (`production` / `development`)
- `ALLOWED_ORIGINS` (comma-separated allowed CORS origins; empty = same-origin only)
- `MAX_TEXT_BODY_BYTES` (default `1048576`)
- `MAX_UPLOAD_BYTES` (default `5242880`; set `4194304` on Vercel)
- `MAX_EXPORT_BYTES` (default `2097152`)
- `MAX_DOCX_UNCOMPRESSED_BYTES` (default `10485760`)
- `MAX_DOCX_ENTRIES` (default `500`)
- `RATE_LIMIT_PER_MINUTE` (default `120`)
- `REQUEST_TIMEOUT_SECONDS` (default `30`)
- `MAX_CONCURRENT_REQUESTS` (default `64`)
- `SHUTDOWN_DELAY_SECONDS` (default `5`)
- `TRUST_PROXY_HEADERS` (default `true`)

---

## 7. Troubleshooting

- **`413 Payload Too Large` on Vercel:** Vercel's default edge limit is 4.5 MB. Reduce file size or deploy to Render/Docker VPS.
- **`400` on PDF/DOCX upload:** Corrupted, encrypted, or non-standard binary PDFs are intentionally rejected instead of falling back to raw binary text parsing.
- **`429 Too Many Requests`:** Per-IP rate limit (`RATE_LIMIT_PER_MINUTE`) triggered; wait for `Retry-After` seconds or increase the limit behind a trusted proxy.
- **CORS blocked:** Set `ALLOWED_ORIGINS=https://your-frontend.example.com` when calling the API from a different origin.

---

## 8. Rollback Instructions

### Git / CI Rollback
```bash
git revert <bad-commit-sha>
git push origin main
```
The GitHub Actions workflow rebuilds, tests, scans, and redeploys the reverted version.

### Render Rollback
In Render Dashboard → **Events / Deploys** → select the last known-good deploy → click **Rollback to this deploy**.

### Vercel Rollback
In Vercel Dashboard → **Deployments** → open the previous healthy deployment menu (`...`) → click **Instant Rollback** (or run `vercel rollback` via CLI).

### Docker Rollback
Retag and restart the previous image digest/tag:
```bash
docker compose down
docker run -d --name pii-redaction-system -p 8080:8080 <previous-image-tag>
```
