import io
import zipfile

import mongomock
import pytest


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own storage, no external keys, and a fresh settings cache."""
    from app.core import config, security

    monkeypatch.setenv("MONGODB_URI", "mongodb://unused.example/")
    monkeypatch.setenv("MONGODB_DATABASE", "androidsec_test")
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-value-that-is-long-enough-for-hs256")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("GOMOBSEC_API_KEY", "")
    monkeypatch.setenv("GOMOBSEC_ENABLED", "true")
    monkeypatch.setenv("STORAGE_ROOT", str(tmp_path / "storage"))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "storage" / "uploads"))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "storage" / "evidence"))
    monkeypatch.setenv("REPORT_DIR", str(tmp_path / "storage" / "reports"))
    monkeypatch.setenv("APP_ENV", "test")
    config.get_settings.cache_clear()
    security.login_limiter.reset()
    security.signup_limiter.reset()
    security.ai_limiter.reset()
    security.scan_limiter.reset()
    yield
    config.get_settings.cache_clear()


@pytest.fixture
def mongo_db():
    client = mongomock.MongoClient()
    return client["androidsec_test"]


def make_apk_bytes(entries: dict[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    contents = {"AndroidManifest.xml": b"<manifest/>", "classes.dex": b"dex\n035\0"}
    if entries is not None:
        contents = entries
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in contents.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.fixture
def apk_bytes():
    return make_apk_bytes()
