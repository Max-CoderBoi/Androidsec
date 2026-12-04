# AndroidSec

A web-based Android APK security assessment platform. It submits APKs to GoMobSec for static analysis, presents scan progress and findings, generates reports, and provides advisory AI remediation through Groq.

## Research contributions

- **Contribution A: Static APK assessment.** GoMobSec findings and report metadata are normalized into a scan summary with severity, coverage, and finding-level validation context.
- **Contribution B: LLM-Assisted Remediation.** A Groq-backed assistant (`backend/app/services/groq_service.py`) that explains one selected finding and suggests defensive fixes. Its output is validated against a schema, labelled advisory, and never changes a finding's verification status.

## Scope and safety

- Android APK static assessment only. Use only APKs you are authorised to assess.
- AndroidSec does not perform dynamic, device, or active server testing. It never installs or executes an uploaded APK on the server.
- Groq and GoMobSec keys live only in the backend `.env`. They are never sent to the browser, logged, or returned in API responses.
- The Groq model is fixed to `openai/gpt-oss-20b`. GoMobSec is accessed remotely through its HTTPS public API.

## Architecture

```
frontend/   Next.js (App Router) + TypeScript + Tailwind. Analyst console.
backend/
  app/core/       settings, constants, security (argon2, JWT, rate limits), redaction, errors
  app/db/         MongoDB Atlas client, indexes, serialisation
  app/api/        dependencies and v1 routes (auth, scans, findings, evidence, correlations, reports, dashboard, system)
  app/services/   storage, gomobsec_service, finding_normalizer, scan_service, correlation_service,
                  groq_service, report_service
  scripts/        create_admin.py (first-user bootstrap)
  tests/          pytest suite (external services mocked)
storage/          protected local files (APKs, evidence, reports). Metadata only in MongoDB.
scripts/start.ps1 Windows launcher (no Docker)
```

MongoDB stores metadata and structured records. APK binaries, evidence attachments and PDFs are stored on disk under `storage/`.

## Prerequisites (Windows 11)

- PowerShell 5.1 or newer
- Python 3.11 or newer (the project was tested with Python 3.13)
- Node.js 20 or newer
- A MongoDB Atlas cluster and its connection string (no local MongoDB server is needed)
- A GoMobSec API key with API access enabled for the account
- Optional: JADX for independent APK inspection

Docker is not used.

## Setup

```powershell
git clone <your-repo-url> androidsec
cd androidsec

# Environment
Copy-Item .env.example .env
# Edit .env and set: MONGODB_URI, JWT_SECRET_KEY (32+ random characters),
# GOMOBSEC_API_KEY, and optionally GROQ_API_KEY.
# GOMOBSEC_BASE_URL defaults to https://gomobsec.ai.
# Do not add GROQ_MODEL; the model is fixed by the backend.

# Backend
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd ..

# Frontend
cd frontend
npm install
cd ..
```

Copy `frontend/.env.local.example` to `frontend/.env.local` if the file is missing. It contains only the public API URL.

## Running

Option A, one command:

```powershell
.\scripts\start.ps1
```

Option B, two terminals:

```powershell
# Terminal 1: API
cd backend
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload

# Terminal 2: UI
cd frontend
npm run dev
```

Open http://localhost:3000 and http://127.0.0.1:8001/docs for the API documentation.

## Account signup

```powershell
cd frontend
npm run dev
```

Open `http://localhost:3000/signup` to create an account with an email and a password of at least 8 characters. Anyone can sign up; every account has the same capabilities and can access only its own scans and reports. Alternatively, create an account from the backend:

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m scripts.create_admin
```

The script prompts for an email and a password of at least 8 characters. For non-interactive use, set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in the environment and run `python -m scripts.create_admin --non-interactive`. There is no default password.

## GoMobSec API configuration

Set `GOMOBSEC_API_KEY` in the backend `.env` using a key generated in the GoMobSec dashboard under **API Keys**. The key is sent only in the backend `X-API-Key` header. `GOMOBSEC_BASE_URL` defaults to `https://gomobsec.ai`; `GOMOBSEC_TIMEOUT` controls individual HTTP requests, and `GOMOBSEC_ENABLED` can disable provider access.

The integration follows GoMobSec's published OpenAPI contract at `https://gomobsec.ai/api/v1/openapi.json`:

- `POST /api/v1/scans` submits the APK as multipart form data with `scan_mode=static`. AndroidSec accepts static scans only.
- `GET /api/v1/scans/{scan_id}` is polled until the provider reports completion or failure.
- `GET /api/v1/scans/{scan_id}/findings` supplies normalized findings.
- `GET /api/v1/scans/{scan_id}/report?format=json` is retained as the original provider report.
- `GET /api/v1/scans` is available for provider history; AndroidSec's scan history remains locally persisted.

The GoMobSec API may document other file types and scan modes, but AndroidSec accepts APKs and requests static analysis only. The OpenAPI contract does not publish account-specific entitlements, rate limits, a maximum upload size, or a concrete finding-property schema. It defines finding items as arbitrary objects and leaves the JSON report schema unspecified. AndroidSec maps recognized common fields, retains the complete provider response privately, and fails the scan rather than silently dropping findings it cannot normalize. Validate provider field mapping against an authenticated sample before relying on normalized output.

AndroidSec does not perform dynamic analysis or active testing, regardless of GoMobSec account entitlements. The published API reference does not list webhook operations, so AndroidSec uses throttled polling.

## Demonstration workflow

1. Sign in.
2. **New Scan:** upload an authorised APK, then tick the authorisation confirmation.
3. Wait for the scan to complete. Its status updates automatically.
4. Review the scan summary, GoMobSec coverage, severity breakdown, and findings.
5. Open a finding to inspect its static evidence and validation context.
6. Select **Explain and suggest fix** for advisory AI remediation; review generated recommendations on the **AI Recommendations** page.
7. Generate and download the PDF report from the scan page or Reports page.

## Known limitations

- Results reflect GoMobSec static analysis only. No runtime or dynamic results are produced.
- GoMobSec polling is deliberately throttled; scans may take longer while the application stays within its provider request budget.
- Groq free-tier usage is limited by account and per-model quotas. Rate-limit responses are shown with a retry time.
- Logout is client-side. The access token is kept in `sessionStorage` and expires after `ACCESS_TOKEN_EXPIRE_MINUTES`. It is not revoked server-side.
- Login and AI rate limits are per process in memory. They reset on restart and do not work across multiple API instances.
- Background scans run in-process. Restarting the API during a scan leaves that scan `running`; use retry after restarting, or delete it.
- The GoMobSec public API allows additional finding fields; AndroidSec maps documented common fields and retains the complete JSON report privately so provider-only metadata is not discarded.
- Admin user management endpoints are not implemented; use the bootstrap script.
- AI recommendations are advisory and depend on the finding details and static-scan context available from GoMobSec.

## Testing

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest -q
```

Tests use an in-memory MongoDB (mongomock) and mocked GoMobSec and Groq clients. No external keys or services are needed.

Frontend:

```powershell
cd frontend
npm run typecheck
npm run build
```

## Security notes

- Upload validation checks the extension, the ZIP signature, the archive structure and the presence of `AndroidManifest.xml`. It also rejects unsafe archive paths and enforces size limits.
- Stored file names are random. Original names are sanitised and kept as metadata only.
- Text evidence is redacted before storage. Redaction is applied to report text and to AI prompts.
- Failed logins are rate limited and return a generic message.


AndroidSec submits APKs to GoMobSec only after validating their extension, ZIP signature, archive paths and Android manifest. The local scan record stores the selected mode and GoMobSec scan ID. Provider status is polled in a background task; findings are normalized and stored in MongoDB only after the provider reports completion. A failed or incomplete provider report is not marked complete. The raw JSON report is stored under the private `storage/gomobsec_reports` directory.

User-facing scan submissions are rate limited to five per minute per account. Provider polling defaults to one request per minute, and a process-local sliding-window budget caps all GoMobSec requests at 60 per hour, leaving headroom below the provider's 100/hour limit. GET requests retry transient network/5xx errors. On provider `429`, AndroidSec honors `Retry-After`, pauses the scan without counting that cooldown against the scan timeout, then resumes the same provider scan. After repeated rate-limit responses, the scan exposes the provider error; retrying it resumes a stored nonterminal provider scan ID instead of submitting the APK again. Upload submissions are never automatically retried because the API does not document an idempotency key and retrying an ambiguous POST could create duplicate scans. The local request budget resets on backend restart and does not coordinate other backend instances or other clients using the same API key; provider-side `429` handling remains active regardless.

Existing historical MobSF scan records remain readable. They are not resubmitted or migrated.

Run backend tests from `androidsec/backend`: `pip install -r requirements-dev.txt` then `pytest -q`. GoMobSec calls are mocked; a successful test suite does not verify the account's live API key or plan entitlements.
#   A n d r i o d s e c  
 