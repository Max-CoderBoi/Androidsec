import json

import httpx
import mongomock
import pytest
from bson import ObjectId

from app.services.finding_normalizer import normalize_gomobsec_findings
from app.services.gomobsec_service import GoMobSecClient, GoMobSecError
from app.services.gridfs_storage import open_download_stream, save_bytes

SAMPLE_FINDINGS = [
    {
        "id": "finding-1",
        "title": "Cleartext traffic",
        "severity": "HIGH",
        "description": "Sensitive data is sent over HTTP.",
        "category": "Network",
        "file_path": "src/network/Client.kt",
        "line_number": 42,
        "component": "com.example.Client",
        "endpoint": "api.example.com",
        "cwe": "CWE-319",
        "cvss_score": 7.5,
        "evidence": "http://api.example.com/login",
        "remediation": "Use HTTPS.",
        "masvs_category": "NETWORK-1",
    },
    {"rule_id": "weak-crypto", "title": "Weak cryptography", "severity": "CRITICAL"},
]
SAMPLE_REPORT = {
    "schema_version": "1.0.0",
    "tool": "GoMobSec",
    "application": {"package": "com.example.app", "platform": "Android", "version": "1.2"},
    "summary": {"total": 2, "critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
    "network_coverage": {"discovered": 3, "assessed": 0, "not_assessed": 3, "active_testing": False},
    "control_coverage": {"total_controls": 24, "tested_controls": 24, "not_tested_controls": 0, "tested_percentage": 100.0},
}


def _client(handler, api_key="unit-test-key", **kwargs):
    return GoMobSecClient(
        api_key=api_key,
        base_url="https://gomobsec.example",
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


def test_submission_uses_documented_header_path_and_multipart_fields(tmp_path):
    apk = tmp_path / "demo.apk"
    apk.write_bytes(b"APK test bytes")
    requests = []

    def handler(request):
        requests.append(request)
        assert request.headers["X-API-Key"] == "unit-test-key"
        body = request.read().decode("latin-1")
        assert 'name="scan_mode"' in body and "dynamic" in body
        assert 'name="project_name"' in body and "demo" in body
        assert 'name="file"; filename="demo.apk"' in body
        return httpx.Response(200, json={
            "scan_id": "scan-123",
            "status": "queued",
            "message": "Scan accepted",
        })

    with _client(handler) as client:
        result = client.submit_scan(apk, "demo.apk", "dynamic")

    assert result["scan_id"] == "scan-123"
    assert requests[0].method == "POST"
    assert requests[0].url.path == "/api/v1/scans"


def test_status_findings_report_and_history_use_documented_paths():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/scans/scan-123":
            return httpx.Response(200, json={
                "scan_id": "scan-123",
                "status": "completed",
                "progress": 100,
                "findings_count": 2,
            })
        if request.url.path.endswith("/findings"):
            return httpx.Response(200, json={
                "scan_id": "scan-123",
                "total": len(SAMPLE_FINDINGS),
                "findings": SAMPLE_FINDINGS,
            })
        if request.url.path.endswith("/report"):
            return httpx.Response(200, json=SAMPLE_REPORT)
        if request.url.path == "/api/v1/scans":
            return httpx.Response(200, json={"scans": [{"scan_id": "scan-123"}]})
        if request.url.path == "/api/v1/health":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404, json={"detail": "unknown path"})

    with _client(handler) as client:
        status = client.wait_for_completion("scan-123", poll_interval_seconds=0)
        findings = client.get_findings("scan-123")
        report = client.get_report("scan-123")
        history = client.list_scans()
        assert client.is_reachable()

    assert status["status"] == "completed"
    assert findings["total"] == 2
    assert report == SAMPLE_REPORT
    assert history["scans"][0]["scan_id"] == "scan-123"
    assert any(path.endswith("/findings") and params["limit"] == "5000" for _, path, params in calls)
    assert any(path.endswith("/report") and params["format"] == "json" for _, path, params in calls)
    assert all(method == "GET" for method, _, _ in calls)


def test_wait_polls_until_completed_and_surfaces_provider_failure():
    states = iter(["running", "completed"])

    def handler(request):
        return httpx.Response(200, json={"scan_id": "s1", "status": next(states)})

    with _client(handler) as client:
        status = client.wait_for_completion("s1", poll_interval_seconds=0)
    assert status["status"] == "completed"

    with _client(lambda request: httpx.Response(
        200, json={"scan_id": "s1", "status": "failed", "error_message": "Plan limit reached"}
    )) as client:
        with pytest.raises(GoMobSecError) as info:
            client.wait_for_completion("s1", poll_interval_seconds=0)
    assert info.value.code == "scan_failed"
    assert "Plan limit reached" in info.value.message


def test_maps_auth_access_rate_limit_timeout_and_invalid_json():
    with _client(lambda request: httpx.Response(401, json={"detail": "Bad key unit-test-key"})) as client:
        with pytest.raises(GoMobSecError) as info:
            client.get_scan_status("s1")
    assert info.value.code == "invalid_key"
    assert "unit-test-key" not in info.value.message

    with _client(lambda request: httpx.Response(403, json={"detail": "Plan does not allow this mode"})) as client:
        with pytest.raises(GoMobSecError) as info:
            client.get_scan_status("s1")
    assert info.value.code == "access_denied"
    assert "Plan does not allow" in info.value.message

    with _client(lambda request: httpx.Response(
        429, headers={"Retry-After": "30"}, json={"detail": "Slow down"}
    )) as client:
        with pytest.raises(GoMobSecError) as info:
            client.get_scan_status("s1")
    assert info.value.code == "rate_limited"
    assert "Retry-After: 30" in info.value.message
    assert info.value.retry_after == 30

    def timeout(request):
        raise httpx.ReadTimeout("timed out", request=request)

    with _client(timeout) as client:
        with pytest.raises(GoMobSecError) as info:
            client.list_scans()
    assert info.value.code == "timeout"

    with _client(lambda request: httpx.Response(200, text="not JSON")) as client:
        with pytest.raises(GoMobSecError) as info:
            client.get_report("s1")
    assert info.value.code == "invalid_response"


def test_status_poll_waits_for_retry_after_and_recovers(monkeypatch):
    responses = iter([
        httpx.Response(429, headers={"Retry-After": "30"}, json={"message": "API quota reached"}),
        httpx.Response(200, json={"scan_id": "s1", "status": "completed", "progress": 100}),
    ])
    sleeps = []
    statuses = []

    with _client(lambda request: next(responses)) as client:
        client._uses_mock_transport = False
        monkeypatch.setattr(client, "_wait_for_provider_slot", lambda: None)
        monkeypatch.setattr("app.services.gomobsec_service.time.sleep", sleeps.append)
        result = client.wait_for_completion("s1", on_status=statuses.append)

    assert sleeps == [30]
    assert result["status"] == "completed"
    assert statuses[0] == {"status": "rate_limited", "progress": None, "retry_after": 30}
    assert statuses[-1]["status"] == "completed"


def test_provider_request_budget_waits_before_sending_more(monkeypatch):
    from app.services import gomobsec_service

    class Budget:
        calls = 0
        ready = False

        def check(self, key):
            assert key == "gomobsec"
            self.calls += 1
            if self.calls <= 2 or self.ready:
                return None
            return 0.25

    budget = Budget()
    requests = []
    sleeps = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"status": "ok"})

    def sleep(delay):
        sleeps.append(delay)
        budget.ready = True

    monkeypatch.setattr(gomobsec_service, "_provider_request_limiter", budget)
    monkeypatch.setattr(gomobsec_service.time, "sleep", sleep)
    with _client(handler) as client:
        client._uses_mock_transport = False
        for _ in range(3):
            client._request("GET", "/api/v1/health")

    assert len(requests) == 3
    assert sleeps == [pytest.approx(0.3)]
    assert client._rate_limit_wait_seconds == pytest.approx(0.3)


def test_get_retries_temporary_provider_errors():
    attempts = 0

    def handler(request):
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            return httpx.Response(503, json={"detail": "Try again"})
        return httpx.Response(200, json={"status": "ok"})

    with _client(handler) as client:
        assert client.is_reachable()
    assert attempts == 2


def test_client_requires_enabled_integration_key_and_https(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setenv("GOMOBSEC_ENABLED", "false")
    get_settings.cache_clear()
    with pytest.raises(GoMobSecError) as info:
        GoMobSecClient()
    assert info.value.code == "provider_disabled"

    monkeypatch.setenv("GOMOBSEC_ENABLED", "true")
    monkeypatch.setenv("GOMOBSEC_API_KEY", "")
    get_settings.cache_clear()
    with pytest.raises(GoMobSecError) as info:
        GoMobSecClient()
    assert info.value.code == "not_configured"

    with pytest.raises(GoMobSecError) as info:
        GoMobSecClient(api_key="key", base_url="http://gomobsec.example")
    assert info.value.code == "invalid_url"


def test_normalizer_maps_available_fields_and_skips_malformed_items():
    items = normalize_gomobsec_findings(
        "scan-1",
        SAMPLE_FINDINGS + [{"title": "Missing severity"}, {"severity": "high"}],
    )
    assert len(items) == 2
    finding = items[0]
    assert finding["source"] == "GoMobSec"
    assert finding["severity"] == "High"
    assert finding["cvss_score"] == 7.5
    assert finding["file_path"] == "src/network/Client.kt"
    assert finding["line_number"] == 42
    assert finding["cwe"] == "CWE-319"
    assert finding["recommendation"] == "Use HTTPS."
    assert finding["provider_ref"]["rule_id"] == "finding-1"
    assert items[1]["severity"] == "Critical"
    assert items[1]["cvss_score"] is None


def test_normalizer_preserves_bounded_provider_analysis_and_string_location():
    items = normalize_gomobsec_findings("scan-1", [{
        "title": "Hardcoded API key",
        "severity": "MEDIUM",
        "location": "resources.arsc:string-pool:4310",
        "ai_analysis": "The key value password=hunter2 needs confirmation.",
        "ai_reason": "Pattern-based scanner result.",
        "agent_validation_status": "FAIL",
        "agent_validation_issues": ["Evidence is redacted."],
        "standard": {"catalog_id": "maswe-0004", "maswe": "MASWE-0004", "ignored": "not retained"},
    }])

    assert len(items) == 1
    assert items[0]["file_path"] == "resources.arsc:string-pool:4310"
    assert "hunter2" not in items[0]["provider_analysis"]["ai_analysis"]
    assert items[0]["provider_analysis"]["agent_validation_status"] == "FAIL"
    assert items[0]["provider_analysis"]["standard"] == {
        "catalog_id": "maswe-0004",
        "maswe": "MASWE-0004",
    }


def test_scan_pipeline_merges_provider_report_validation_context_by_location():
    from app.services.scan_service import _merge_provider_report_findings

    report_findings = [
        {"title": "Repeated detector", "file": "a.xml", "location": "a.xml:1", "ai_analysis": "First context"},
        {"title": "Repeated detector", "file": "b.xml", "location": "b.xml:2", "ai_analysis": "Second context",
         "agent_validation_status": "FAIL"},
    ]
    merged = _merge_provider_report_findings(
        [{"title": "Repeated detector", "file_path": "b.xml", "severity": "High"}],
        {"findings": report_findings},
    )

    assert merged[0]["ai_analysis"] == "Second context"
    assert merged[0]["agent_validation_status"] == "FAIL"
    assert merged[0]["severity"] == "High"


def test_pipeline_persists_provider_status_report_and_normalized_findings(tmp_path, monkeypatch):
    from app.core.config import get_settings
    from app.services import scan_service

    monkeypatch.setenv("GOMOBSEC_API_KEY", "test-provider-key")
    monkeypatch.setenv("STORAGE_ROOT", str(tmp_path / "storage"))
    get_settings.cache_clear()
    db = mongomock.MongoClient()["androidsec_test"]
    scan_id = ObjectId()
    apk_id, _, _ = save_bytes(db, b"test", 100, kind="apks", original_name="demo.apk")
    db.scans.insert_one({
        "_id": scan_id,
        "storage_path": apk_id,
        "original_filename": "demo.apk",
        "analysis_type": "static",
        "status": "queued",
    })

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def submit_scan(self, path, original_name, mode):
            assert original_name == "demo.apk" and mode == "static"
            return {"scan_id": "provider-123", "status": "queued"}

        def wait_for_completion(self, scan_id, on_status=None):
            status = {"scan_id": scan_id, "status": "completed", "progress": 100}
            on_status(status)
            return status

        def get_findings(self, scan_id, on_rate_limit=None):
            return {"scan_id": scan_id, "total": len(SAMPLE_FINDINGS), "findings": SAMPLE_FINDINGS}

        def get_report(self, scan_id, on_rate_limit=None):
            return SAMPLE_REPORT

    monkeypatch.setattr(scan_service, "GoMobSecClient", FakeClient)
    scan_service.run_provider_scan(db, str(scan_id))

    scan = db.scans.find_one({"_id": scan_id})
    assert scan["status"] == "completed"
    assert scan["provider"] == "gomobsec"
    assert scan["provider_scan_id"] == "provider-123"
    assert scan["analysis_type"] == "static"
    assert scan["package_name"] == "com.example.app"
    assert scan["version_name"] == "1.2"
    assert scan["provider_report_summary"]["control_coverage"]["tested_controls"] == 24
    assert scan["provider_report_summary"]["network_coverage"]["discovered"] == 3
    assert scan["summary"]["finding_count"] == 2
    finding = db.findings.find_one({"scan_id": str(scan_id)})
    assert finding["source"] == "GoMobSec"
    with open_download_stream(db, scan["provider_report_path"], "provider_reports") as report_stream:
        saved_report = json.loads(report_stream.read())
    assert saved_report["report"] == SAMPLE_REPORT


def test_pipeline_retains_raw_report_and_fails_if_findings_are_not_normalizable(tmp_path, monkeypatch):
    from app.core.config import get_settings
    from app.services import scan_service

    monkeypatch.setenv("GOMOBSEC_API_KEY", "test-provider-key")
    monkeypatch.setenv("STORAGE_ROOT", str(tmp_path / "storage"))
    get_settings.cache_clear()
    db = mongomock.MongoClient()["androidsec_test"]
    scan_id = ObjectId()
    apk_id, _, _ = save_bytes(db, b"test", 100, kind="apks", original_name="demo.apk")
    db.scans.insert_one({
        "_id": scan_id,
        "storage_path": apk_id,
        "original_filename": "demo.apk",
        "analysis_type": "static",
        "status": "queued",
    })

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def submit_scan(self, path, original_name, mode):
            return {"scan_id": "provider-unknown-schema", "status": "queued"}

        def wait_for_completion(self, scan_id, on_status=None):
            return {"scan_id": scan_id, "status": "completed", "progress": 100}

        def get_findings(self, scan_id, on_rate_limit=None):
            return {"scan_id": scan_id, "total": 1, "findings": [{"opaque_provider_field": "value"}]}

        def get_report(self, scan_id, on_rate_limit=None):
            return {"opaque_report_field": "value"}

    monkeypatch.setattr(scan_service, "GoMobSecClient", FakeClient)
    scan_service.run_provider_scan(db, str(scan_id))

    scan = db.scans.find_one({"_id": scan_id})
    assert scan["status"] == "failed"
    assert scan["error_code"] == "incomplete_report"
    assert "provider_report_path" in scan
    with open_download_stream(db, scan["provider_report_path"], "provider_reports") as report_stream:
        saved_report = json.loads(report_stream.read())
    assert saved_report["findings"]["findings"][0]["opaque_provider_field"] == "value"


def test_retry_resumes_an_active_provider_scan_without_resubmitting(tmp_path, monkeypatch):
    from app.core.config import get_settings
    from app.services import scan_service

    monkeypatch.setenv("GOMOBSEC_API_KEY", "test-provider-key")
    monkeypatch.setenv("STORAGE_ROOT", str(tmp_path / "storage"))
    get_settings.cache_clear()
    db = mongomock.MongoClient()["androidsec_test"]
    scan_id = ObjectId()
    apk_id, _, _ = save_bytes(db, b"test", 100, kind="apks", original_name="demo.apk")
    db.scans.insert_one({
        "_id": scan_id,
        "storage_path": apk_id,
        "original_filename": "demo.apk",
        "analysis_type": "static",
        "status": "failed",
        "error_code": "rate_limited",
        "provider": "gomobsec",
        "provider_scan_id": "provider-existing",
        "provider_status": "running",
    })

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def submit_scan(self, *args):
            raise AssertionError("an active provider scan must not be submitted again")

        def wait_for_completion(self, scan_id, on_status=None):
            status = {"scan_id": scan_id, "status": "completed", "progress": 100}
            on_status(status)
            return status

        def get_findings(self, scan_id, on_rate_limit=None):
            return {"scan_id": scan_id, "total": len(SAMPLE_FINDINGS), "findings": SAMPLE_FINDINGS}

        def get_report(self, scan_id, on_rate_limit=None):
            return SAMPLE_REPORT

    monkeypatch.setattr(scan_service, "GoMobSecClient", FakeClient)
    scan_service.run_provider_scan(db, str(scan_id))

    scan = db.scans.find_one({"_id": scan_id})
    assert scan["status"] == "completed"
    assert scan["provider_scan_id"] == "provider-existing"
