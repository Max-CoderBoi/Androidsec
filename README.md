# AndroidSec

AndroidSec is a web-based platform for static security assessment of Android APK files. It provides a complete workflow for authenticated users to upload APKs, run static scans through GoMobSec, review normalised findings, generate PDF reports, and request advisory AI remediation through Groq.

The platform consists of a Next.js frontend and a FastAPI backend. MongoDB stores application data and file contents in GridFS.

## Key Features

- **Secure account access:** User signup and login with Argon2 password hashing and JWT authentication.
- **APK validation:** Extension, ZIP signature, archive structure, manifest, path, and size checks.
- **Static APK analysis:** Upload and poll GoMobSec static scans through the backend.
- **Finding management:** Severity summaries, finding details, evidence, correlations, and review status.
- **Advisory AI remediation:** Groq-backed explanations and defensive fix suggestions for selected findings.
- **PDF reports:** Generate and download reports from the scan or reports interface.
- **Protected storage:** APKs, evidence, and reports are stored in MongoDB GridFS with randomised filenames.
- **Audit-friendly redaction:** Sensitive text is redacted before report and AI prompt processing.

## Technology Stack

| Layer | Technology |
| --- | --- |
| Frontend | Next.js 15, React 19, TypeScript, Tailwind CSS |
| Backend | Python 3.11+, FastAPI, Uvicorn |
| Database | MongoDB Atlas or another MongoDB-compatible deployment |
| Static analysis | GoMobSec public API |
| AI remediation | Groq API |
| Reports | ReportLab PDF generation |

## Project Structure

```text
Androidsec/
├── backend/
│   ├── app/
│   │   ├── api/v1/routes/  # Auth, scans, findings, evidence, correlations, reports
│   │   ├── core/           # Configuration, security, redaction, errors
│   │   ├── db/             # MongoDB connection and indexes
│   │   └── services/       # Scan, provider, storage, correlation, AI, and report logic
│   ├── scripts/            # First-user bootstrap script
│   └── tests/              # Backend pytest suite
├── frontend/
│   ├── app/                # Next.js App Router pages
│   ├── components/         # Shared and application components
│   └── lib/                # API client and shared types
├── scripts/
│   └── start.ps1           # Windows launcher
├── .env.example
└── README.md
```

Uploaded APKs, evidence attachments, PDF reports, and raw GoMobSec reports are stored in MongoDB GridFS. A persistent application disk is not required for Render deployment. `STORAGE_ROOT`, `UPLOAD_DIR`, `EVIDENCE_DIR`, and `REPORT_DIR` are optional temporary-file location overrides only; defaults use the system temp directory, and the backend does not create these directories at startup.

## Prerequisites

Install the following:

- Windows 10 or Windows 11
- PowerShell 5.1 or newer
- Python 3.11 or newer
- Node.js 20 or newer
- MongoDB Atlas or another reachable MongoDB deployment
- A GoMobSec API key

Groq is optional. Static APK assessment and reporting do not require Groq. AI remediation remains disabled until `GROQ_API_KEY` is configured.

## Installation

Open PowerShell in the project directory:

```powershell
cd Androidsec

Copy-Item .env.example .env
```

Edit `.env` and configure at least:

```dotenv
MONGODB_URI=mongodb+srv://username:password@cluster.example.mongodb.net
JWT_SECRET_KEY=replace_this_with_a_random_secret_of_at_least_32_characters
GOMOBSEC_API_KEY=your_gomobsec_api_key
GROQ_API_KEY=your_optional_groq_api_key
```

Do not commit `.env` or API credentials.

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
cd ..
```

### Frontend

```powershell
cd frontend
npm install
cd ..
```

The frontend uses `http://127.0.0.1:8001/api/v1` by default. To use another backend URL, create `frontend/.env.local`:

```dotenv
NEXT_PUBLIC_API_BASE_URL=http://127.0.0.1:8001/api/v1
```

## Running the Application

### Option 1: Start with the Windows launcher

From the `Androidsec` directory:

```powershell
.\scripts\start.ps1
```

The launcher opens separate backend and frontend PowerShell windows. It creates the Python virtual environment and installs frontend dependencies if they do not already exist.

### Option 2: Start the services manually

Start the backend:

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

Start the frontend in a second terminal:

```powershell
cd frontend
npm run dev
```

Open:

- Frontend: <http://localhost:3000>
- API documentation: <http://127.0.0.1:8001/docs>
- Health check: <http://127.0.0.1:8001/health>

## Create an Account

Open <http://localhost:3000/signup> and enter an email address and a password of at least eight characters.

For local bootstrap or CLI setup, run:

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m scripts.create_admin
```

For non-interactive bootstrap:

```powershell
$env:ADMIN_EMAIL = "admin@example.com"
$env:ADMIN_PASSWORD = "your-secure-password"
python -m scripts.create_admin --non-interactive
```

The application does not include a default password.

## Scan Workflow

1. Sign in at the frontend.
2. Select **New Scan**.
3. Upload an APK that you are authorised to assess.
4. Confirm the authorisation acknowledgement.
5. Wait for the static scan status to update.
6. Review the severity summary and normalised findings.
7. Open a finding to inspect evidence and correlation details.
8. Optionally generate Groq-based advisory remediation.
9. Generate and download a PDF report.

## GoMobSec Integration

AndroidSec uses the following provider operations:

| Operation | Purpose |
| --- | --- |
| `POST /api/v1/scans` | Submit an APK for static analysis |
| `GET /api/v1/scans/{scan_id}` | Poll scan status |
| `GET /api/v1/scans/{scan_id}/findings` | Retrieve findings |
| `GET /api/v1/scans/{scan_id}/report?format=json` | Retain the original provider JSON report |

The API key is used only by the backend and is never exposed to the browser. Provider requests are throttled and retried for transient network or server errors. A provider `429` response pauses polling according to `Retry-After`; retries continue the existing provider scan rather than uploading the APK again.

## Environment Variables

| Variable | Purpose | Default |
| --- | --- | --- |
| `APP_NAME` | Application name | `AndroidSec` |
| `APP_ENV` | Runtime mode | `development` |
| `BACKEND_HOST` | Backend host | `127.0.0.1` |
| `BACKEND_PORT` | Backend port | `8001` |
| `FRONTEND_ORIGIN` | Allowed frontend CORS origin | `http://localhost:3000` |
| `MONGODB_URI` | MongoDB connection string | None |
| `MONGODB_DATABASE` | MongoDB database name | `androidsec` |
| `JWT_SECRET_KEY` | JWT signing secret | Placeholder |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access-token lifetime | `30` |
| `GOMOBSEC_BASE_URL` | GoMobSec HTTPS base URL | `https://gomobsec.ai` |
| `GOMOBSEC_API_KEY` | GoMobSec API key | None |
| `GOMOBSEC_TIMEOUT` | Provider HTTP timeout in seconds | `30` |
| `GOMOBSEC_ENABLED` | Enable provider scans | `true` |
| `GROQ_API_KEY` | Groq API key | None |
| `GROQ_TIMEOUT_SECONDS` | Groq HTTP timeout in seconds | `30` |
| `MAX_APK_SIZE_MB` | Maximum accepted APK size | `100` |
| `MAX_EVIDENCE_SIZE_MB` | Maximum evidence file size | `15` |
| `STORAGE_ROOT` | Temporary-file root override | System temp directory |
| `UPLOAD_DIR` | APK validation/provider-upload temp directory | Under `STORAGE_ROOT` |
| `EVIDENCE_DIR` | Evidence processing temp directory | Under `STORAGE_ROOT` |
| `REPORT_DIR` | PDF generation temp directory | Under `STORAGE_ROOT` |

Use a random JWT secret with at least 32 characters. In production, startup rejects a placeholder or weak secret.

## Testing

### Backend

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest -q
```

Backend tests use `mongomock` and mocked provider clients. External MongoDB, GoMobSec, and Groq services are not required.

### Frontend

```powershell
cd frontend
npm run typecheck
npm run build
```

## Security and Scope

- AndroidSec performs static assessment only. It does not execute or dynamically instrument an APK.
- Upload the application only with proper authorisation.
- APKs are checked for the APK/ZIP structure and `AndroidManifest.xml`.
- Unsafe archive paths and oversized uploads are rejected.
- Stored files use random names; original names remain metadata.
- Evidence text and report text are passed through redaction before storage or AI use.
- Provider and Groq credentials remain in backend environment variables.
- AI output is advisory and does not automatically change finding verification status.
- Tokens are held in browser `sessionStorage` for this implementation and are not revoked server-side after logout.
- Login and AI limits are process-local and reset when the backend restarts.
- Background scans run in-process. Restarting the backend during a scan may leave it in a `running` state.

## Known Limitations

- Provider availability and account entitlements determine live scan results.
- GoMobSec account limits and finding schemas may change independently of AndroidSec.
- Provider polling is intentionally throttled and may take longer for large scans.
- Groq usage depends on the configured account quota and model availability.
- Rate limits are not coordinated across multiple backend instances.
- Admin user-management endpoints are not included; use the bootstrap script.
- Historical MobSF records, if present from an earlier implementation, remain readable and are not resubmitted.

## Troubleshooting

### MongoDB connection fails

- Verify `MONGODB_URI` and database credentials.
- Check the cluster's network access and IP allowlist.
- Confirm that DNS and internet access are available.

### GoMobSec scans fail

- Verify `GOMOBSEC_API_KEY`.
- Confirm `GOMOBSEC_ENABLED=true`.
- Check provider quota and account entitlements.
- Review backend logs for provider HTTP errors.

### AI remediation is unavailable

- Set `GROQ_API_KEY` in the backend `.env`.
- Restart the backend after changing environment variables.
- Check provider quota and retry information.

### Frontend cannot reach the API

- Confirm the backend is running on port `8001`.
- Confirm `FRONTEND_ORIGIN` matches `http://localhost:3000`.
- If using a custom port or host, set `NEXT_PUBLIC_API_BASE_URL` in `frontend/.env.local`.
