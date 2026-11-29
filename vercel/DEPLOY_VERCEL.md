# Deploying to Vercel (Java 21 Container Runtime)

This folder (`vercel/`) contains the Vercel configuration files for running this Java 21 application on **Vercel's Container Runtime** (Vercel Functions + Fluid Compute).

> The repository root **already includes** `vercel.json` (`{"framework": "container"}`), `Dockerfile`, and `.dockerignore`, so you can deploy directly from the repository root without copying files.

---

## Important Limits on Vercel

Before deploying to Vercel, note these platform limits:
1. **4.5 MB Upload Cap (Default):** Vercel rejects incoming requests/responses larger than **4.5 MB** (`413 FUNCTION_PAYLOAD_TOO_LARGE`) before they reach Java (Pro + Fluid Compute Performance allows up to 20 MiB). Keep uploaded `.pdf`/`.docx`/`.txt` files under 4.5 MB.
2. **Ephemeral In-Memory History:** Because Vercel scales idle containers down to zero, the Dashboard stats and Scan History reset when the container restarts. (PII detection/redaction itself works normally.)

---

## Option A — Easiest: Deploy via Vercel Website (GitHub)

1. Push this repository to GitHub (`main` branch).
2. Go to [https://vercel.com/new](https://vercel.com/new) and sign in with GitHub.
3. Click **Import** next to your `Redaction-System` repository.
4. Keep **Root Directory** as `./` (repository root).
5. Vercel will detect `vercel.json` (`"framework": "container"`) and `Dockerfile`.
   - If asked for **Framework Preset**, select **Other / Container**.
6. Under **Environment Variables**, add:
   - `APP_ENV` = `production`
   - `MAX_UPLOAD_BYTES` = `4194304` *(matches Vercel's 4.5 MB request limit)*
   - `RATE_LIMIT_PER_MINUTE` = `120`
   - `TRUST_PROXY_HEADERS` = `true`
   - *(Optional)* `ALLOWED_ORIGINS` = `https://your-project.vercel.app`
7. Click **Deploy**. Vercel will build the Docker image, enable HTTPS automatically, and give you a live `https://...vercel.app` URL.

---

## Option B — Deploy from Terminal (Vercel CLI)

Requires **Node.js** installed locally:

```powershell
# 1. Install Vercel CLI (one-time)
npm install -g vercel

# 2. Go to the project root
cd D:\java\project\personal-info-redaction-system-java

# 3. Log in to your Vercel account
vercel login

# 4. Link project and deploy to production
vercel --prod
```

When prompted by `vercel --prod`:
- **Set up and deploy?** -> `Y`
- **Which scope?** -> Select your account
- **Link to existing project?** -> `N` (first time)
- **What's your project's name?** -> e.g. `pii-redaction-system`
- **In which directory is your code located?** -> `./`

---

## Option C — Automated Deploys with GitHub Actions

Add these 3 secrets in **GitHub Repository -> Settings -> Secrets and variables -> Actions**:
- `VERCEL_TOKEN` (from Vercel Account Settings -> Tokens)
- `VERCEL_ORG_ID` (from `.vercel/project.json` after `vercel link` or Vercel Team Settings)
- `VERCEL_PROJECT_ID` (from Vercel Project Settings -> General)

The included `.github/workflows/ci-cd.yml` workflow will automatically run Maven tests, scan the Docker image with Trivy, and deploy to Vercel on every push to `main`.

---

## Verify After Deployment

Once deployed, open:
- `https://<your-app>.vercel.app/` -> Web UI loads
- `https://<your-app>.vercel.app/health` -> Returns `{"status":"ok",...}`
