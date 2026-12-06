import io
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.security import hash_password
from app.db.mongo import get_db
from app.main import app
from tests.conftest import make_apk_bytes


@pytest.fixture
def client(mongo_db, monkeypatch):
    # Routes use Depends(get_db); authentication calls get_db() directly. Patch both to the in-memory DB.
    mongo_db.users.create_index("email", unique=True)
    app.dependency_overrides[get_db] = lambda: mongo_db
    monkeypatch.setattr("app.api.deps.get_db", lambda: mongo_db)
    yield TestClient(app)
    app.dependency_overrides.clear()


def _user(db, email, role="analyst", password="correct-horse-battery"):
    from datetime import datetime, timezone

    result = db.users.insert_one({"email": email, "password_hash": hash_password(password), "role": role,
                                  "status": "active", "created_at": datetime.now(timezone.utc)})
    return str(result.inserted_id)


def _login(client, email, password="correct-horse-battery"):
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['data']['access_token']}"}


def test_login_success_and_me(client, mongo_db):
    _user(mongo_db, "analyst@example.com")
    headers = _login(client, "analyst@example.com")
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["data"]["email"] == "analyst@example.com"
    assert "password_hash" not in me.json()["data"]


def test_signup_creates_multiple_accounts_and_returns_token(client, mongo_db):
    response = client.post("/api/v1/auth/signup", json={
        "email": "User@Example.com",
        "password": "eight888",
    })

    assert response.status_code == 200
    user = response.json()["data"]["user"]
    assert user["email"] == "user@example.com"
    assert "role" not in user
    assert "password_hash" not in user
    assert client.get("/api/v1/auth/me", headers={
        "Authorization": f"Bearer {response.json()['data']['access_token']}",
    }).json()["data"]["email"] == "user@example.com"

    second = client.post("/api/v1/auth/signup", json={
        "email": "another@example.com",
        "password": "another8",
    })
    assert second.status_code == 200
    assert mongo_db.users.count_documents({}) == 2


def test_signup_requires_eight_character_password(client, mongo_db):
    short_password = client.post("/api/v1/auth/signup", json={
        "email": "user@example.com",
        "password": "seven77",
    })
    assert short_password.status_code == 422
    assert mongo_db.users.count_documents({}) == 0

    accepted = client.post("/api/v1/auth/signup", json={
        "email": "user@example.com",
        "password": "eight888",
    })
    assert accepted.status_code == 200


def test_signup_rejects_duplicate_email(client):
    payload = {"email": "user@example.com", "password": "eight888"}
    assert client.post("/api/v1/auth/signup", json=payload).status_code == 200
    duplicate = client.post("/api/v1/auth/signup", json={
        "email": "USER@example.com",
        "password": "another8",
    })
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "email_exists"


def test_wrong_password_gives_generic_error(client, mongo_db):
    _user(mongo_db, "a@example.com")
    response = client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "nope"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"


def test_protected_routes_require_token(client):
    assert client.get("/api/v1/scans").status_code == 401
    assert client.get("/api/v1/dashboard/summary").status_code == 401


def test_login_is_rate_limited(client, mongo_db):
    _user(mongo_db, "rl@example.com")
    for _ in range(10):
        client.post("/api/v1/auth/login", json={"email": "rl@example.com", "password": "bad-password-x"})
    response = client.post("/api/v1/auth/login", json={"email": "rl@example.com", "password": "bad-password-x"})
    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_upload_rejects_non_apk_extension(client, mongo_db):
    _user(mongo_db, "u@example.com")
    headers = _login(client, "u@example.com")
    response = client.post("/api/v1/scans", headers=headers,
                           files={"file": ("app.zip", io.BytesIO(make_apk_bytes()), "application/zip")})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_extension"


def test_upload_rejects_fake_apk_content(client, mongo_db):
    _user(mongo_db, "u2@example.com")
    headers = _login(client, "u2@example.com")
    response = client.post("/api/v1/scans", headers=headers,
                           files={"file": ("app.apk", io.BytesIO(b"not a zip"), "application/vnd.android.package-archive")})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_apk"


def test_valid_upload_creates_scan_and_duplicate_is_conflict(client, mongo_db):
    _user(mongo_db, "up@example.com")
    headers = _login(client, "up@example.com")
    payload = make_apk_bytes()
    first = client.post("/api/v1/scans", headers=headers,
                        files={"file": ("bank.apk", io.BytesIO(payload), "application/vnd.android.package-archive")})
    assert first.status_code == 202, first.text
    scan = first.json()["data"]
    assert len(scan["sha256"]) == 64
    assert scan["original_filename"] == "bank.apk"
    assert scan["provider"] == "gomobsec"
    assert scan["analysis_type"] == "static"
    assert "storage_path" not in scan
    assert scan["status"] in ("queued", "failed", "uploaded", "running")

    # GoMobSec is not configured in tests, so the background task marks the scan failed with a clear reason.
    status = client.get(f"/api/v1/scans/{scan['id']}/status", headers=headers).json()["data"]
    assert status["status"] == "failed"
    assert status["error_code"] == "not_configured"

    duplicate = client.post("/api/v1/scans", headers=headers,
                            files={"file": ("bank-copy.apk", io.BytesIO(payload), "application/vnd.android.package-archive")})
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "duplicate_apk"


def test_report_download_streams_from_gridfs_and_scan_delete_cleans_files(client, mongo_db):
    from bson import ObjectId

    from app.services.gridfs_storage import save_bytes

    user_id = _user(mongo_db, "gridfs-report@example.com")
    headers = _login(client, "gridfs-report@example.com")
    scan_id = ObjectId()
    apk_id, _, _ = save_bytes(mongo_db, b"apk", 100, kind="apks", original_name="demo.apk")
    evidence_id, _, _ = save_bytes(mongo_db, b"evidence", 100, kind="evidence", original_name="capture.txt")
    mongo_db.scans.insert_one({
        "_id": scan_id, "user_id": user_id, "storage_path": apk_id,
        "original_filename": "demo.apk", "status": "completed", "analysis_type": "static",
        "sha256": "a" * 64, "created_at": datetime.now(timezone.utc),
    })
    mongo_db.evidence.insert_one({"scan_id": str(scan_id), "storage_path": evidence_id})

    created = client.post(f"/api/v1/scans/{scan_id}/reports", headers=headers)
    assert created.status_code == 201, created.text
    report = created.json()["data"]
    assert "storage_path" not in report

    download = client.get(f"/api/v1/reports/{report['id']}/download", headers=headers)
    assert download.status_code == 200
    assert download.content.startswith(b"%PDF")
    assert "attachment" in download.headers["content-disposition"]
    assert mongo_db["_test_gridfs_reports"].count_documents({}) == 1

    deleted = client.delete(f"/api/v1/scans/{scan_id}", headers=headers)
    assert deleted.status_code == 200
    for kind in ("apks", "evidence", "reports"):
        assert mongo_db[f"_test_gridfs_{kind}"].count_documents({}) == 0


def test_accounts_cannot_see_each_others_scans(client, mongo_db):
    _user(mongo_db, "owner@example.com")
    _user(mongo_db, "other@example.com")
    owner_headers = _login(client, "owner@example.com")
    other_headers = _login(client, "other@example.com")
    created = client.post("/api/v1/scans", headers=owner_headers,
                          files={"file": ("x.apk", io.BytesIO(make_apk_bytes()), "application/vnd.android.package-archive")})
    scan_id = created.json()["data"]["id"]
    assert client.get(f"/api/v1/scans/{scan_id}", headers=other_headers).status_code == 404
    assert client.get(f"/api/v1/scans/{scan_id}", headers=owner_headers).status_code == 200


def test_non_static_scan_modes_are_rejected(client, mongo_db):
    _user(mongo_db, "dynamic@example.com")
    headers = _login(client, "dynamic@example.com")
    response = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"scan_mode": "dynamic"},
        files={"file": ("dynamic.apk", io.BytesIO(make_apk_bytes()), "application/vnd.android.package-archive")},
    )
    assert response.status_code == 422


def test_scan_submission_is_rate_limited_per_account(client, mongo_db):
    _user(mongo_db, "limited@example.com")
    headers = _login(client, "limited@example.com")
    apk = make_apk_bytes()
    first = client.post(
        "/api/v1/scans",
        headers=headers,
        files={"file": ("limited.apk", io.BytesIO(apk), "application/vnd.android.package-archive")},
    )
    assert first.status_code == 202
    for _ in range(4):
        duplicate = client.post(
            "/api/v1/scans",
            headers=headers,
            files={"file": ("limited.apk", io.BytesIO(apk), "application/vnd.android.package-archive")},
        )
        assert duplicate.status_code == 409
    limited = client.post(
        "/api/v1/scans",
        headers=headers,
        files={"file": ("limited.apk", io.BytesIO(apk), "application/vnd.android.package-archive")},
    )
    assert limited.status_code == 429
    assert limited.headers["Retry-After"]


def test_remediation_without_groq_key_is_clear_and_non_breaking(client, mongo_db):
    _user(mongo_db, "ai@example.com")
    headers = _login(client, "ai@example.com")
    scan_id = client.post("/api/v1/scans", headers=headers,
                          files={"file": ("ai.apk", io.BytesIO(make_apk_bytes()), "application/vnd.android.package-archive")}
                          ).json()["data"]["id"]
    mongo_db.findings.insert_one({"scan_id": scan_id, "title": "Cleartext", "severity": "High",
                                  "category": "Network", "verification_status": "unreviewed", "fingerprint": "x"})
    finding_id = str(mongo_db.findings.find_one({"scan_id": scan_id})["_id"])
    response = client.post(f"/api/v1/findings/{finding_id}/remediation", headers=headers)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "ai_not_configured"
    assert "GROQ_API_KEY" in response.json()["error"]["message"]
    status = client.get("/api/v1/system/ai-status", headers=headers).json()["data"]
    assert status == {"configured": False, "model": "openai/gpt-oss-20b"}


def test_remediation_list_is_limited_to_the_current_users_scans(client, mongo_db):
    _user(mongo_db, "remediation-owner@example.com")
    _user(mongo_db, "remediation-other@example.com")
    owner_headers = _login(client, "remediation-owner@example.com")
    other_headers = _login(client, "remediation-other@example.com")

    def create_scan(headers, name):
        response = client.post(
            "/api/v1/scans",
            headers=headers,
            files={"file": (name, io.BytesIO(make_apk_bytes()), "application/vnd.android.package-archive")},
        )
        return response.json()["data"]["id"]

    owner_scan = create_scan(owner_headers, "owner.apk")
    other_scan = create_scan(other_headers, "other.apk")
    for scan_id, title in ((owner_scan, "Owner finding"), (other_scan, "Other finding")):
        finding = mongo_db.findings.insert_one({
            "scan_id": scan_id,
            "title": title,
            "severity": "High",
            "category": "Network",
            "verification_status": "unreviewed",
        })
        mongo_db.remediations.insert_one({
            "finding_id": str(finding.inserted_id),
            "scan_id": scan_id,
            "status": "generated",
            "response": {
                "summary": f"Advice for {title}",
                "recommended_fixes": ["Use TLS"],
                "verification_steps": ["Verify HTTPS"],
            },
            "model_name": "test-model",
            "generated_at": datetime.now(timezone.utc),
        })

    response = client.get("/api/v1/remediations", headers=owner_headers)
    assert response.status_code == 200
    data = response.json()["data"]
    assert len(data) == 1
    assert data[0]["finding_title"] == "Owner finding"
    assert data[0]["scan_filename"] == "owner.apk"
    assert data[0]["summary"] == "Advice for Owner finding"
    assert client.get("/api/v1/remediations", headers=other_headers).json()["data"][0]["finding_title"] == "Other finding"


def test_verification_update_is_persisted_and_validated(client, mongo_db):
    _user(mongo_db, "v@example.com")
    headers = _login(client, "v@example.com")
    scan_id = client.post("/api/v1/scans", headers=headers,
                          files={"file": ("v.apk", io.BytesIO(make_apk_bytes()), "application/vnd.android.package-archive")}
                          ).json()["data"]["id"]
    mongo_db.findings.insert_one({"scan_id": scan_id, "title": "T", "severity": "Low", "category": "C",
                                  "verification_status": "unreviewed", "fingerprint": "y"})
    finding_id = str(mongo_db.findings.find_one({"scan_id": scan_id})["_id"])
    bad = client.patch(f"/api/v1/findings/{finding_id}/verification", headers=headers,
                       json={"status": "auto-confirmed"})
    assert bad.status_code == 400
    good = client.patch(f"/api/v1/findings/{finding_id}/verification", headers=headers,
                        json={"status": "needs_review", "note": "check manually"})
    assert good.json()["data"]["verification_status"] == "needs_review"


def test_dashboard_is_empty_honest_when_no_data(client, mongo_db):
    _user(mongo_db, "d@example.com")
    headers = _login(client, "d@example.com")
    data = client.get("/api/v1/dashboard/summary", headers=headers).json()["data"]
    assert data["total_scans"] == 0
    assert data["completed_scans"] == 0
    assert data["correlated_relationships"] == 0
    assert data["generated_remediations"] == 0


def test_evidence_correlation_review_workflow_never_confirms_finding(client, mongo_db):
    _user(mongo_db, "wf@example.com")
    headers = _login(client, "wf@example.com")
    scan_id = client.post("/api/v1/scans", headers=headers,
                          files={"file": ("wf.apk", io.BytesIO(make_apk_bytes()), "application/vnd.android.package-archive")}
                          ).json()["data"]["id"]
    # Scan completed state is set directly here because the provider is mocked out in this workflow test.
    from bson import ObjectId

    mongo_db.scans.update_one({"_id": ObjectId(scan_id)}, {"$set": {"status": "completed"}})
    mongo_db.findings.insert_one({"scan_id": scan_id, "title": "Cleartext traffic permitted", "category": "Network",
                                  "severity": "High", "endpoint": "api.example.com", "component": None,
                                  "file_path": None, "provider_ref": {"section": "network_security", "rule_id": None},
                                  "verification_status": "unreviewed", "fingerprint": "wf-fp"})

    evidence = client.post(f"/api/v1/scans/{scan_id}/evidence", headers=headers, data={
        "type": "burp_request", "title": "Login request over HTTP", "notes": "Authorization: Bearer abcdef123456",
        "observed_behavior": "cleartext_traffic", "host": "api.example.com",
    })
    assert evidence.status_code == 201, evidence.text
    assert "abcdef123456" not in evidence.text

    run = client.post(f"/api/v1/scans/{scan_id}/correlate", headers=headers)
    assert run.status_code == 200 and run.json()["data"]["generated"] == 1

    listing = client.get(f"/api/v1/scans/{scan_id}/correlations", headers=headers).json()
    assert listing["meta"]["total"] == 1
    correlation = listing["data"][0]
    assert correlation["rule_id"] == "COR-001"
    assert correlation["status"] == "suggested"

    accepted = client.patch(f"/api/v1/correlations/{correlation['id']}", headers=headers,
                            json={"status": "accepted", "review_note": "Matches proxy capture"})
    assert accepted.json()["data"]["status"] == "accepted"

    finding = mongo_db.findings.find_one({"scan_id": scan_id})
    assert finding["verification_status"] == "unreviewed"
