# AndroidSec - Project Documentation Dossier

**Purpose:** Comprehensive technical and academic foundation for the VJTI FYP Stage 2 Black Book.

**Status:** Verified project analysis; not the final Black Book.

**Academic Details**

- Project Title: AndroidSec
- Programme: Bachelor of Technology (B.Tech.) in Computer Engineering
- Batch: 2027
- Institute: Veermata Jijabai Technological Institute (VJTI), Mumbai
- Department: Computer Engineering
- Academic Year: 2026-2027
- Project Guide: Prof. Kiran K. Joshi
- Guide Email: kkjoshi@it.vjti.ac.in
- Students:
  1. Dipesh Rajendra Chavan - 241070903
  2. Akash Anand Patil - 241070901
  3. Mohd Husain Sakarwala - 241070904

Institutional signatures, dates, official letterheads and unprovided administrative details must use placeholders until supplied.

---

## 1. Project Overview

AndroidSec is a web-based Android APK static security assessment platform. It allows authenticated users to upload and validate APK files, submit them to GoMobSec for static analysis, review normalised findings and severity, add analyst evidence, correlate static findings with observations, request Groq-assisted remediation, and generate PDF reports.

### 1.1 Verified Objective

The implemented system addresses the need to provide a centralised, repeatable workflow for authorised Android static security assessment. It combines provider findings with local finding management and analyst review instead of presenting raw scanner output alone.

### 1.2 Implemented Scope

- Account signup and login.
- JWT-based protected API access.
- APK upload and validation.
- Static-only GoMobSec scan submission and status polling.
- Normalised MongoDB findings.
- Severity, source, category and verification filtering.
- Analyst verification status and notes.
- Analyst-entered evidence attachments.
- Deterministic static/dynamic correlation suggestions.
- Groq AI remediation for individual findings.
- ReportLab PDF generation.
- Dashboard and system status information.
- User isolation for scans, findings, evidence, remediation and reports.

### 1.3 Scope That Is Not Implemented

- Dynamic APK execution or runtime instrumentation.
- Frida script execution or shell command execution.
- Active server testing or network probing.
- Server-side JWT revocation or refresh tokens.
- Role-based administration or admin user management.
- Multi-instance distributed rate limiting.
- Production orchestration or containerisation.
- A live validated end-to-end GoMobSec account entitlement matrix.
- A formal detection benchmark or measured accuracy report.

The README and source code consistently describe AndroidSec as static assessment only. Static-only scope is a verified implementation constraint.

---

## 2. Verified Technology Stack

| Layer | Technology | Verification |
| --- | --- | --- |
| Frontend framework | Next.js 15.1.4 | `frontend/package.json` |
| UI library | React 19.0.0 | `frontend/package.json` |
| Language | TypeScript 5.7.2 | `frontend/package.json` and `tsconfig.json` |
| Styling | Tailwind CSS 3.4.17 | `frontend/package.json` and `tailwind.config.ts` |
| Charts | Recharts 2.15.0 | `frontend/package.json` |
| Icons | Lucide React 0.468.0 | `frontend/package.json` |
| Backend framework | FastAPI 0.115.6 | `backend/requirements.txt` |
| Server | Uvicorn 0.32.1 | `backend/requirements.txt` |
| Language | Python 3.13 successfully used for validation | Environment result; project requires 3.11+ |
| Database | MongoDB via PyMongo 4.10.1 | `app/db/mongo.py` |
| Test database | mongomock 4.3.0 | Backend test fixtures |
| Password hashing | Argon2 | `app/core/security.py` |
| Authentication | PyJWT HS256 bearer tokens | `app/core/security.py` |
| HTTP client | HTTPX 0.28.1 | GoMobSec integration |
| Static scanner | GoMobSec public API | `app/services/gomobsec_service.py` |
| AI provider | Groq SDK 0.13.1 | `app/services/groq_service.py` |
| Fixed AI model | `openai/gpt-oss-20b` | `app/core/constants.py` |
| PDF generation | ReportLab 4.2.5 | `app/services/report_service.py` |
| Windows launch | PowerShell script | `scripts/start.ps1` |

### 2.1 Technology Notes

- GoMobSec is verified as the configured static scanner. The source no longer contains an active default MobSF integration; limited historical compatibility remains in database and frontend fields.
- Groq is implemented and the model is fixed in source. AI calls occur only after a live API key is configured.
- MongoDB Atlas is supported, but MongoDB-compatible deployments can also be used with a valid connection URI.
- Docker is not implemented.
- The frontend is not server-side authenticated; it uses browser `sessionStorage` and validates protected API requests through bearer tokens.

---

## 3. Complete Feature List

### 3.1 Authentication and Account Management

- Email and password signup.
- Password minimum of eight characters.
- Email lowercasing and duplicate-email prevention.
- Argon2 password hashing.
- JWT access tokens.
- Current-user endpoint.
- Client-side logout.
- Generic invalid-credential response.
- Login, signup and scan submission rate limiting.

Relevant files:

- `backend/app/api/v1/routes/auth.py`
- `backend/app/core/security.py`
- `backend/app/api/deps.py`
- `frontend/app/login/page.tsx`
- `frontend/app/signup/page.tsx`

### 3.2 APK Upload and Validation

- Browser-side `.apk` extension and 100 MB limit checks.
- Server-side extension enforcement.
- SHA-256 file hashing.
- Random storage filename.
- Sanitised original filename.
- ZIP signature verification.
- ZIP readability verification.
- `AndroidManifest.xml` presence verification.
- ZIP-slip-style unsafe path rejection.
- Duplicate APK detection per user.
- Static scan mode enforcement.
- Authorisation acknowledgement in the UI.

Relevant files:

- `backend/app/api/v1/routes/scans.py`
- `backend/app/services/storage.py`
- `frontend/app/(app)/upload/page.tsx`
- `frontend/lib/api.ts`

### 3.3 Static Scanning

- Scan submission as multipart data.
- Provider header `X-API-Key`.
- Provider status polling.
- 30-minute provider completion timeout.
- Poll interval of 60 seconds.
- GET retry for timeout and transport failures.
- 502/503/504 retry handling.
- Provider 429 handling with `Retry-After`.
- In-process provider request budget of 60 requests per hour.
- Resume of an existing provider scan on retry.
- No automatic retry of ambiguous provider POST submissions.
- Raw provider JSON report storage.
- Provider report summary extraction.
- Normalised finding persistence.
- Failure state with redacted provider error details.

Relevant files:

- `backend/app/services/gomobsec_service.py`
- `backend/app/services/scan_service.py`
- `backend/app/services/finding_normalizer.py`
- `storage/gomobsec_reports/`

### 3.4 Findings and Analyst Review

- Paginated global and scan-specific finding lists.
- Severity filtering.
- Category filtering.
- Source filtering.
- Verification filtering.
- Verification statuses: `unreviewed`, `needs_review`, `confirmed`, `false_positive`.
- Analyst notes redacted before storage.
- Finding-to-correlation relationships.
- Latest remediation returned with finding detail.

Relevant files:

- `backend/app/api/v1/routes/findings.py`
- `frontend/app/(app)/findings/page.tsx`
- `frontend/app/(app)/findings/[id]/page.tsx`

### 3.5 Evidence and Correlation

- Evidence types: Frida log, Burp request, Burp response, screenshot, manual observation and other.
- Allowed text and image extensions.
- Evidence file size limit.
- Text evidence redaction and excerpt storage.
- PNG and JPEG signature checks.
- Deterministic rules for cleartext traffic, exported components, sensitive storage and authentication weaknesses.
- Shared endpoint or component/file keys required.
- Duplicate-fingerprint correlation.
- Analyst statuses: suggested, accepted, rejected or needs review.
- Accepting a correlation does not confirm the associated finding.

Relevant files:

- `backend/app/api/v1/routes/evidence.py`
- `backend/app/api/v1/routes/correlations.py`
- `backend/app/services/correlation_service.py`

### 3.6 AI Remediation

- Groq key read only from backend configuration.
- Fixed model `openai/gpt-oss-20b`.
- Fixed prompt version `remediation-v2-static-context`.
- Pydantic validation of model JSON.
- Redacted, bounded finding and evidence context.
- Static-scan scope explicitly included in the system prompt.
- Provider AI/agent findings treated as hypotheses.
- Structured fields: summary, why it matters, impact, fixes, verification steps, code example and limitations.
- Failure and provider error records.
- Re-generation and existing-remediation reuse.
- Advisory-only labelling.

Relevant files:

- `backend/app/services/groq_service.py`
- `backend/app/api/v1/routes/findings.py`
- `frontend/components/ai-panel.tsx`
- `frontend/app/(app)/remediations/page.tsx`

### 3.7 Reporting and Dashboard

- Report generation only for completed scans.
- A4 ReportLab PDF.
- Executive summary and severity table.
- Finding table and detail sections.
- Analyst evidence section.
- Correlation section.
- AI remediation section.
- Static-scope limitation statement.
- Secret redaction.
- Report SHA-256 and size metadata.
- Authenticated PDF download.
- Dashboard aggregates for user-owned scans.

Relevant files:

- `backend/app/services/report_service.py`
- `backend/app/api/v1/routes/reports.py`
- `frontend/app/(app)/reports/page.tsx`
- `frontend/app/(app)/dashboard/page.tsx`

---

## 4. Problem Addressed and Motivation

### 4.1 Problem

Android applications may contain insecure configurations, unsafe APIs, data exposure risks, hardcoded secrets or weak implementation choices. Users, developers and analysts need an organised way to submit an APK, obtain static findings, interpret scanner output and produce an auditable report.

### 4.2 Motivation

- APKs require specialised analysis tools and technical knowledge.
- Raw scanner output may not map directly to a finding-management workflow.
- Static indicators can be false positives and require analyst review.
- Automated provider explanations do not prove exploitability.
- Development teams need a single result, evidence and remediation view.

### 4.3 Existing Approaches and Limitations

Typical approaches include standalone MobSF-style scanners, commercial mobile application security platforms, IDE/lint tools and manual JADX or dynamic testing. Their limitations for this project context include:

- Different output schemas.
- Limited cross-tool traceability.
- False positives and missing runtime context.
- Manual report compilation.
- No centralised user workflow.
- AI explanations that may treat assumptions as proof.
- Difficulty correlating static indicators with analyst observations.

These are general implementation motivations and not claims that all existing tools share every limitation.

### 4.4 Proposed AndroidSec Solution

AndroidSec provides a single web workflow using a remote static scanner, local normalisation and MongoDB storage, deterministic correlation, analyst review, bounded Groq-assisted explanation and PDF reporting. It explicitly separates scanner observations, analyst evidence and AI recommendations.

---

## 5. Technical Architecture

### 5.1 Component Diagram

```text
Browser / Next.js Frontend
    |
    | Bearer JWT, REST, multipart APK upload
    v
FastAPI Backend
    |-----------------------------|
    | MongoDB                     | Local protected storage
    | users, scans, findings,     | uploads, evidence, reports,
    | evidence, correlations,     | gomobsec_reports
    | remediations, reports       |
    |                             |
    |------ GoMobSec HTTPS API    |
    |       static scan, findings |
    |       report, status        |
    |
    |------ Groq HTTPS API
            remediation generation
```

### 5.2 Frontend Responsibilities

- Authentication forms.
- Workspace navigation and route protection.
- APK selection and progress display.
- Scan and finding filtering.
- Dashboard charts and summary cards.
- Security graph visualisation.
- Evidence and correlation interfaces, if exposed by the available UI.
- AI remediation display and regeneration controls.
- PDF download.
- System status display.

### 5.3 Backend Responsibilities

- Request validation.
- Authentication and account isolation.
- File validation and storage.
- Provider communication.
- Finding normalisation.
- Scan lifecycle management.
- Correlation computation.
- AI prompt assembly and output validation.
- PDF rendering.
- API error handling and pagination.
- Configuration status reporting.

### 5.4 Communication

- Frontend API base: `http://127.0.0.1:8001/api/v1`.
- Requests use JSON or multipart form data.
- Protected endpoints use `Authorization: Bearer <JWT>`.
- Successful responses use `{ "data": ..., "meta": ... }`.
- Errors use `{ "error": { "code": ..., "message": ... } }`.

---

## 6. Database Design

MongoDB is document-based. Collections are implicit rather than schema-classes.

### 6.1 `users`

Typical fields:

- `email`
- `password_hash`
- `status`
- `created_at`
- `last_login_at`

Unique index: `email`.

### 6.2 `scans`

Typical fields:

- `user_id`
- `original_filename`
- `storage_path`
- `size_bytes`
- `sha256`
- `provider`
- `provider_scan_id`
- `analysis_type`
- `provider_status`
- `provider_progress`
- `provider_report_path`
- `status`
- `error_code`
- `error_summary`
- `summary`
- package/version/application metadata
- timestamps

Indexes:

- SHA-256
- status and created time
- user and created time

### 6.3 `findings`

Typical fields:

- `scan_id`
- `fingerprint`
- title and description
- severity
- category and source
- component, file path, endpoint and line
- CWE and MASVS/OWASP metadata
- evidence summary
- provider analysis
- verification status and review metadata
- timestamps

Indexes:

- scan and severity
- fingerprint
- severity

### 6.4 `evidence`

Typical fields:

- `scan_id`
- `finding_id`
- evidence type
- title and notes
- observed behaviour
- source tool
- host, endpoint, component and file path
- method
- storage and hash metadata
- redacted excerpt
- author
- timestamps

Index:

- scan and created time

### 6.5 `correlations`

Typical fields:

- `scan_id`
- `identity`
- rule ID and version
- kind
- finding and evidence IDs
- match strength
- match reason
- key
- status
- review metadata
- stale flag
- timestamps

Index:

- scan and rule ID

### 6.6 `remediations`

Typical fields:

- `finding_id`
- `scan_id`
- status
- model name
- prompt version
- response
- review status
- requested user
- timestamps

Index:

- finding and created time

### 6.7 `reports`

Typical fields:

- `scan_id`
- `report_filename`
- storage path
- SHA-256
- size
- creator
- created time

Index:

- scan and created time

---

## 7. API Documentation

All protected routes require a bearer JWT unless specifically described as public.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Public liveness probe |
| POST | `/api/v1/auth/signup` | Create account |
| POST | `/api/v1/auth/login` | Sign in and receive JWT |
| POST | `/api/v1/auth/logout` | Client-side logout acknowledgement |
| GET | `/api/v1/auth/me` | Current user profile |
| POST | `/api/v1/scans` | Upload APK and queue static scan |
| GET | `/api/v1/scans` | Paginated, filterable scan list |
| GET | `/api/v1/scans/{scan_id}` | Scan detail |
| GET | `/api/v1/scans/{scan_id}/status` | Scan status |
| POST | `/api/v1/scans/{scan_id}/start` | Start or retry provider analysis |
| GET | `/api/v1/scans/{scan_id}/findings` | Findings for a scan |
| DELETE | `/api/v1/scans/{scan_id}` | Delete scan and owned files |
| GET | `/api/v1/findings` | Global user finding list |
| GET | `/api/v1/findings/{finding_id}` | Finding detail |
| PATCH | `/api/v1/findings/{finding_id}/verification` | Update verification status |
| POST | `/api/v1/findings/{finding_id}/remediation` | Generate remediation |
| POST | `/api/v1/findings/{finding_id}/remediation/regenerate` | Regenerate remediation |
| GET | `/api/v1/findings/{finding_id}/remediation` | Latest remediation |
| GET | `/api/v1/remediations` | Paginated generated remediation list |
| POST | `/api/v1/scans/{scan_id}/evidence` | Add evidence |
| GET | `/api/v1/scans/{scan_id}/evidence` | List evidence |
| GET | `/api/v1/evidence/{evidence_id}` | Evidence detail |
| DELETE | `/api/v1/evidence/{evidence_id}` | Delete evidence |
| POST | `/api/v1/scans/{scan_id}/correlate` | Run correlation |
| GET | `/api/v1/scans/{scan_id}/correlations` | List correlations |
| PATCH | `/api/v1/correlations/{correlation_id}` | Review correlation |
| POST | `/api/v1/scans/{scan_id}/reports` | Generate PDF |
| GET | `/api/v1/reports` | List reports |
| GET | `/api/v1/reports/{report_id}/download` | Download PDF |
| GET | `/api/v1/dashboard/summary` | Aggregate dashboard |
| GET | `/api/v1/system/ai-status` | AI configuration status |
| GET | `/api/v1/system/status` | Database/provider/storage status |

### 7.1 Response Envelope

List and detail APIs generally return:

```json
{
  "data": {},
  "meta": {}
}
```

Paginated responses include `page`, `page_size`, `total` and `total_pages`.

### 7.2 Error Format

```json
{
  "error": {
    "code": "error_code",
    "message": "User-facing message"
  }
}
```

---

## 8. End-to-End Workflow

1. User signs up or logs in.
2. Backend validates credentials and returns a JWT.
3. Frontend stores the token in `sessionStorage`.
4. User selects an APK and confirms authorisation.
5. Browser performs initial size and extension checks.
6. Backend checks account, extension and scan submission rate.
7. Backend streams the upload to storage while hashing and enforcing the size limit.
8. Backend validates the ZIP signature, archive readability, manifest and unsafe paths.
9. APK SHA-256 is checked for an existing scan owned by the user.
10. A scan document is created with `uploaded` status.
11. FastAPI schedules a background GoMobSec static scan task.
12. Scan status changes to `queued`, then `running`.
13. GoMobSec receives the static multipart submission.
14. Provider status is polled every 60 seconds.
15. Findings and JSON report are fetched after completion.
16. Raw provider data is retained in `storage/gomobsec_reports`.
17. Provider findings are merged with report context and normalised.
18. Malformed or unnormalisable findings fail rather than produce a false complete scan.
19. Normalised findings are stored in MongoDB.
20. User reviews findings, evidence and correlations.
21. Optional Groq remediation is generated from redacted static context.
22. Remediation is labelled advisory and stored locally.
23. Completed scan can produce a PDF report.
24. Report and findings remain isolated to the owning account.

---

## 9. Static Analysis Workflow

### 9.1 Provider Submission

AndroidSec submits only `scan_mode=static`. The provider receives:

- APK multipart file.
- `scan_mode=static`.
- Project name based on the sanitised original filename.

### 9.2 Provider Status

Terminal states include completed, failed and cancelled variants. Status polling also records progress and provider `429` retry times.

### 9.3 Finding Normalisation

The normaliser maps provider fields such as:

- severity/risk/level
- title/name/rule name
- category/type
- file/path/location
- endpoint/URL
- line number
- CVSS
- CWE
- MASVS
- description, recommendation and evidence

Items missing a valid severity or title are skipped. The pipeline fails if the provider finding count differs from the successfully normalised count.

### 9.4 Provider Analysis Preservation

Selected provider fields are retained in bounded `provider_analysis`, including agent validation status, validation note and issues, AI analysis, exploitability, confidence, CVSS vectors and MASVS/MASWE standards.

---

## 10. AI Remediation Workflow

1. User selects a finding.
2. Backend verifies ownership.
3. Backend applies a process-local AI rate limit.
4. Backend checks the Groq API key.
5. The finding and approved evidence are assembled.
6. Static-scan scope and untrusted-evidence instructions are added.
7. Sensitive text is redacted and values are truncated.
8. Groq receives JSON-object output instructions.
9. The fixed model `openai/gpt-oss-20b` is called with low temperature.
10. JSON is parsed and validated against a Pydantic schema.
11. Valid output is stored as remediation.
12. Invalid, empty or provider-error outputs remain visible as failed attempts.
13. AI output does not change finding verification status.

---

## 11. PDF Report Workflow

The report is created only after a scan reaches `completed`.

Included sections:

- Assessment report title and generation time.
- Application and scan metadata.
- Executive summary.
- Severity distribution.
- Static assessment scope.
- Provider control and network coverage, if available.
- Findings table and detail.
- Analyst evidence.
- Reviewed correlations.
- Advisory AI remediation.
- Limitations and review notes.

The report stores a SHA-256 value and size in MongoDB. Redaction is applied before rendering.

---

## 12. Security Analysis

### 12.1 Implemented Controls

- Argon2 password hashing.
- JWT bearer authentication.
- Minimum password length.
- Generic login failure.
- User-specific resource checks.
- No password hash or role exposure in public user serialization.
- APK size limits.
- ZIP signature and manifest validation.
- Unsafe archive path rejection.
- Random storage filenames.
- Storage deletion confined to configured directories.
- Secret and credential redaction.
- Bounded provider and AI prompt fields.
- Static-only scope enforcement.
- AI output schema validation.
- Provider keys held only in backend environment.
- Protected PDF download and report ownership.
- CORS restricted to configured frontend origin.

### 12.2 Identified Limitations and Risks

- Logout is client-side only.
- JWTs are not revoked or refreshed.
- Rate limiting is process memory, not distributed.
- Background tasks run in the backend process.
- Restarting during a provider scan can leave it running.
- MongoDB stores metadata and local paths; physical storage encryption is external.
- There is no malware or threat detection on the uploaded APK itself before provider submission beyond archive validation.
- Correlation logic is deterministic and not evidence of exploitability.
- Provider and AI findings can contain false positives.
- Session storage is vulnerable to browser XSS exposure if XSS protection fails.
- npm reported dependency vulnerabilities in the frontend dependency tree and should be addressed before production.

---

## 13. Testing and Actual Results

### 13.1 Backend Test Environment

- Python 3.13.1 virtual environment.
- Pytest 8.3.4.
- mongomock 4.3.0.
- In-memory database and mocked provider clients.
- External keys were not needed.

### 13.2 Actual Backend Results

Command:

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -q
```

Result:

```text
65 passed in 10.59s
```

No backend test failures were observed in the validation run.

### 13.3 Actual Frontend Results

Commands:

```powershell
cd frontend
npm run typecheck
npm run build
```

Results:

- TypeScript typecheck passed.
- Next.js production build passed.
- Static and dynamic routes compiled successfully.
- npm reported 5 dependency vulnerabilities: 2 low, 2 high, 1 critical.
- npm reported that Next.js 15.1.4 has a known vulnerability and requested an upgrade.

These dependency warnings must be documented and addressed before production deployment.

### 13.4 Functional Test Coverage

- Signup, duplicate email and password validation.
- Login, JWT and current-user profile.
- Protected-route access.
- Login and scan submission rate limits.
- APK extension and fake ZIP rejection.
- Valid upload and duplicate APK handling.
- Account isolation.
- Static-only scan mode enforcement.
- Missing Groq configuration.
- Remediation account isolation.
- Verification status validation.
- Dashboard empty state.
- Evidence/correlation workflow without automatic finding confirmation.

### 13.5 Provider and Normaliser Coverage

- Provider submission path and multipart fields.
- Provider status, findings, report and history paths.
- Completion and provider failure states.
- Authentication, authorization, timeout and malformed JSON errors.
- Provider 429 and retry handling.
- Provider request budget.
- Temporary GET retry.
- HTTPS/API-key validation.
- Normalizer field mapping.
- Malformed finding removal.
- Bounded provider analysis and redaction.
- Report-context merge.
- Raw report retention.
- Retry resume of an existing provider scan.

### 13.6 AI Coverage

- Missing API key.
- Fixed model and advisory flag.
- Prompt redaction.
- Static scope and provider-validation context.
- Authentication, timeout and connection errors.
- Groq rate limits.
- Malformed JSON.
- Schema violations.
- Empty provider completions.
- Bad-request provider details.

### 13.7 Storage and Report Coverage

- Unsafe filename handling.
- Random storage names.
- SHA-256 and size limits.
- Oversized file rejection.
- Valid APK and manifest checks.
- Non-ZIP rejection.
- ZIP-slip rejection.
- PDF creation.
- PDF content and secret redaction.

### 13.8 Test Categories Requiring Separate Execution

The repository has unit and integration-style tests but the current suite does not provide:

- Browser end-to-end Playwright/Cypress tests.
- Real GoMobSec account tests.
- Live Groq model results.
- Real MongoDB Atlas load or failover tests.
- APK detection accuracy benchmarks.
- False-positive/false-negative benchmarks.
- Scan time measurements.
- API latency measurements.
- Concurrent-user or load-testing measurements.
- Mobile-device dynamic testing.
- Penetration-testing results.

Do not report these as passed or measured.

---

## 14. Actual Repository Evidence

### 14.1 Stored Provider Reports

Two raw GoMobSec report files exist under `storage/gomobsec_reports/`:

- `6b11dd026945112dd7f89308.json`
- `6b12e9cd2f73c7063d7afe4a.json`

They demonstrate provider status, report, finding and application metadata. They should be reviewed before inclusion in the Black Book and must be checked for secrets or identifying application information.

One stored report contains a GoMobSec result for an OWASP UnCrackable-style APK with 19 findings in the findings payload and associated report summary counts. Another stored report contains 101 findings for a large application sample and includes a mixture of high, medium, low and informational items. These files are evidence of successful provider JSON compatibility, not proof of AndroidSec detection accuracy.

### 14.2 Screenshots

No screenshot files or screenshot directories were found in the repository. Required screenshots must be captured on the final configured environment and added to the Black Book.

### 14.3 Live Run Evidence

No live MongoDB URI or provider credentials should be committed in the documentation. Live screenshots and outputs require a configured local or test environment.

---

## 15. Required Diagrams

### 15.1 System Architecture Diagram

Show:

- Browser.
- Next.js frontend.
- FastAPI backend.
- Authentication dependency.
- MongoDB collections.
- Local storage directories.
- GoMobSec API.
- Groq API.
- Report generation.
- User isolation boundary.

### 15.2 Use Case Diagram

Actors:

- Authenticated analyst/user.
- GoMobSec service.
- Groq service.
- MongoDB.

Use cases:

- Signup/login.
- Upload APK.
- Start/retry static scan.
- View scan progress.
- Review findings.
- Update verification.
- Add evidence.
- Run/review correlations.
- Generate remediation.
- Generate/download report.

### 15.3 Level 0 and Level 1 Data Flow Diagram

Level 0:

- External user, GoMobSec and Groq.
- Process AndroidSec.
- MongoDB and local storage.

Level 1:

- Authentication.
- Upload and validation.
- Scan orchestration.
- Normalisation.
- Finding review.
- Evidence/correlation.
- AI remediation.
- Report generation.

### 15.4 Activity Diagram

Main flow:

- Login.
- Upload.
- Authorisation check.
- Validate APK.
- Duplicate check.
- Queue provider scan.
- Poll provider.
- Normalise results.
- Review findings.
- Optional evidence/correlation.
- Optional AI remediation.
- Generate PDF.

### 15.5 Sequence Diagram

Recommended participants:

- User.
- Next.js frontend.
- FastAPI.
- MongoDB.
- Local storage.
- GoMobSec.
- Groq.

Show:

- Login sequence.
- APK upload sequence.
- Provider polling sequence.
- Finding normalisation sequence.
- AI remediation sequence.
- PDF download sequence.

### 15.6 ER Diagram

Entities:

- User.
- Scan.
- Finding.
- Evidence.
- Correlation.
- Remediation.
- Report.

Relationships:

- User 1:N Scan.
- Scan 1:N Finding.
- Scan 1:N Evidence.
- Finding 1:N Evidence (optional).
- Scan 1:N Correlation.
- Finding N:N? Representation is indirect through `source_finding_ids`.
- Finding 1:N Remediation.
- Scan 1:N Report.

Use MongoDB ObjectIds and business ID strings consistently.

### 15.7 APK Scanning Workflow

Show browser validation, server validation, duplicate check, provider submission, status polling, report retrieval, normalisation and terminal states.

### 15.8 AI Remediation Workflow

Show finding selection, ownership check, rate limit, key check, redaction, prompt assembly, Groq call, Pydantic validation and storage.

### 15.9 Deployment Architecture

Show local Windows deployment with separate Next.js and FastAPI processes, MongoDB Atlas, local storage, HTTPS provider services and optional proxy/production hardening. Do not claim Docker or cloud deployment has been implemented.

---

## 16. Required Screenshots and Evidence

Capture the following only after running the final environment:

1. Signup screen.
2. Login screen.
3. Login validation and rate-limit error.
4. Dashboard with at least one completed scan.
5. New Scan interface and authorisation checkbox.
6. APK upload progress.
7. Duplicate APK validation.
8. Invalid file/unsupported content validation.
9. Scan progress and provider status.
10. Completed scan detail.
11. Findings list with filters.
12. Finding detail.
13. Analyst verification controls.
14. Evidence upload and evidence listing.
15. Correlation suggestion and review.
16. AI remediation output.
17. Missing Groq API key or provider error.
18. Remediation list.
19. PDF report list.
20. Downloaded PDF first and findings pages.
21. Settings page showing MongoDB, GoMobSec and Groq status.
22. API Swagger `/docs` page.
23. Health endpoint response.
24. Representative backend test output.
25. Frontend typecheck/build output.

For each screenshot, record:

- Environment/date.
- User role/account type.
- Test APK name or anonymised package.
- Provider status.
- Whether Groq was configured.
- Expected and observed result.

---

## 17. Literature Survey Topics

### 17.1 Verified Official Topics

- Android application components and manifest security.
- Android permissions and security model.
- Android WebView security.
- OWASP MASVS controls.
- OWASP MASTG testing procedures.
- OWASP Mobile Application Security Top 10.
- CWE weakness classification.
- CVSS severity and scoring.
- Static application security testing.
- API and JWT security.
- MongoDB application security.
- FastAPI and OpenAPI.
- Secure software supply-chain considerations.
- LLM-assisted remediation risks and prompt injection.

### 17.2 Suggested Academic References

These references are suggested and must be bibliographically verified before citing.

- Arzt, S. et al., “FlowDroid: Precise Context, Flow, Field, Object-Sensitive and Lifecycle-Aware Taint Analysis for Android.”
- Enck, W. et. al., work on TaintDroid or Android application security analysis.
- Sadeghi, A. et al., mobile app security analysis survey work.
- Reaves, B. et al., Android security and mobile app analysis research.
- Qiu, A. or Amuskar? No: do not cite until verified.
- Research on false-positive reduction in static analysis.
- Research on LLM-generated software vulnerability explanations and remediation reliability.

### 17.3 Verified Official References

The following are official references and should be used if their current content matches the final document:

- Android Developers, Application Security Best Practices: `https://developer.android.com/topic/security/best-practices`
- Android Developers, Manifest Overview: `https://developer.android.com/guide/topics/manifest/manifest-intro`
- OWASP Mobile Application Security Verification Standard: `https://mas.owasp.org/MASVS/`
- OWASP Mobile Application Security Testing Guide: `https://mas.owasp.org/MASTG/`
- OWASP Mobile Top 10: `https://owasp.org/www-project-mobile-top-10/`
- CWE catalogue: `https://cwe.mitre.org/data/index.html`
- CVSS specification: `https://www.first.org/cvss/`
- FastAPI: `https://fastapi.tiangolo.com/`
- Next.js: `https://nextjs.org/docs`
- MongoDB: `https://www.mongodb.com/docs/`
- Groq API documentation: `https://console.groq.com/docs`
- ReportLab documentation: `https://docs.reportlab.com/`
- GoMobSec OpenAPI, if the service contract is supplied or cited: `https://gomobsec.ai/api/v1/openapi.json`

The project should explicitly distinguish official documentation, peer-reviewed literature and unverified web claims.

---

## 18. Limitations and Future Scope

### 18.1 Current Limitations

- Static analysis only.
- No runtime/dynamic validation.
- Provider findings remain dependent on GoMobSec availability.
- Provider findings may include false positives.
- AI output may be inaccurate and is advisory.
- Local provider request budget is process-local.
- Login and AI limits are not distributed.
- Account model has no role hierarchy.
- Local token logout has no server revocation.
- No formal benchmark for detection accuracy.
- No browser end-to-end test suite.
- No high availability or container deployment.
- Historical MobSF fields remain in types but are not the active provider flow.

### 18.2 Suggested Future Scope

- Dynamic sandbox integration.
- Frida or runtime evidence only in an isolated, authorised environment.
- Server-side refresh tokens and revocation.
- Redis or database-backed distributed rate limiting.
- Role-based access control and project workspaces.
- Multi-provider static analysis and deduplicated findings.
- Evidence-linked verification workflow.
- API and browser end-to-end test automation.
- Accuracy benchmark with labelled APK datasets.
- Performance and concurrency measurements.
- Containerised deployment.
- Centralised secret management.
- Audit logging.
- HTTPS/TLS reverse proxy.
- Vulnerability report versioning.
- Export formats such as SARIF or JSON.
- Human review interface for AI confidence.
- Real-time scan progress with WebSockets or Server-Sent Events.
- Data retention and secure deletion policy.

Future scope should distinguish realistic implementation plans from suggestions not currently implemented.

---

## 19. Chapter-wise Mapping

| Chapter | Suggested Content |
| --- | --- |
| Abstract | Project summary, static scope, high-level workflow and expected users |
| Introduction | Problem, motivation, objectives, scope |
| Literature Survey | Android security, OWASP, static analysis, tools and LLM-assisted remediation |
| System Analysis | Existing approaches, requirements and feasibility |
| Requirements Specification | Verified functional/non-functional requirements |
| Proposed System | AndroidSec architecture and contributions |
| System Design | DFD, use case, activity, sequence and ER diagrams |
| Implementation | Frontend, backend, database, GoMobSec and Groq modules |
| Security Implementation | Authentication, validation, storage, redaction and limitations |
| Testing | Test strategy and 65 actual backend test results |
| Results and Discussion | Screenshots, provider evidence and implementation observations |
| Conclusion | Achievements and static-only scope |
| Future Scope | Verified limitations and planned enhancements |
| References | Peer-reviewed and official sources |
| Appendices | API list, environment variables, test cases, source index |

---

## 20. Missing Information and Evidence

The following information is needed for the final Black Book:

- Project abstract written/approved by the team.
- Objectives and problem statement approved by the guide.
- Module or student-wise contribution matrix.
- List of sensors/hardware; none are required in the verified project.
- Final deployment host, OS and machine specifications.
- Live software versions and configuration used for demonstration.
- Final test APK names, package names and authorisation basis.
- Actual screenshots.
- Live provider account status and entitlements.
- Live Groq usage evidence and model account status.
- MongoDB deployment type and region.
- Number of real end-to-end scans performed.
- Any real PDF reports generated.
- Guide-approved literature survey and final references.
- Institutional title, approval and submission pages.
- Head of Department name and signature.
- Principal name and signature.
- Date of submission.
- Date of approval.
- Candidate names or external examiner fields.

Do not invent screenshots, scan counts or academic results.

---

## 21. Prioritized Questions for the Three Students

1. **Which APKs were used for final live demonstration, and may their package names and filenames be included?**
2. **Which end-to-end workflow was demonstrated live: dashboard only, completed scan, AI remediation or PDF report?**
3. **How many live GoMobSec scans were completed, and what provider finding severity totals were observed?**
4. **Were Groq remediation responses successfully generated in the live demo, and may representative redacted screenshots be supplied?**
5. **Can the team provide test APKs and actual application names without credentials or confidential source information?**
6. **What MongoDB deployment was used for the demo: MongoDB Atlas or a local-compatible deployment?**
7. **What exact Windows, Python and Node.js versions were used for the demonstration?**
8. **Which team members developed each module, and what was each student's contribution?**
9. **What project abstract and objectives were approved by Prof. Kiran K. Joshi?**
10. **What sample screen or report layout should be included for the required VJTI format?**

Additional institutional questions must be answered by the department rather than inferred:

- [Head of Department Name]
- [Department Head Signature]
- [Principal Name]
- [Principal Signature]
- [Date of Submission]
- [Date of Approval]
- [Other Required Institutional Details]
