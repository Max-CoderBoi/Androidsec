from pypdf import PdfReader

from app.services.report_service import build_report


def test_report_is_generated_and_secrets_are_redacted(tmp_path):
    secret = "gsk_ABCDEFGHIJKLMNOPQRSTUVWX1234"
    scan = {"original_filename": "bank.apk", "package_name": "com.example.bank", "version_name": "1.0",
            "sha256": "a" * 64, "status": "completed", "analysis_type": "static", "provider": "gomobsec"}
    findings = [{"id": "f1", "title": f"Token leaked {secret}", "severity": "High", "category": "Storage",
                 "verification_status": "unreviewed", "component": "com.example.Store", "source": "GoMobSec",
                 "description": "password=hunter2"}]
    evidence = [{"type": "frida_log", "title": "log", "observed_behavior": "sensitive_value_exposed",
                 "notes": "Authorization: Bearer zzzzzzzzzzzzzzzzzzzz"}]
    path = build_report(tmp_path / "r.pdf", scan, findings, evidence, [], {}, {"GoMobSec": "API v1"})

    assert path.read_bytes().startswith(b"%PDF")
    text = "\n".join(page.extract_text() for page in PdfReader(str(path)).pages)
    assert "AndroidSec Assessment Report" in text
    assert "com.example.bank" in text
    assert "advisory" in text.lower()
    assert secret not in text
    assert "zzzzzzzzzzzzzzzzzzzz" not in text
