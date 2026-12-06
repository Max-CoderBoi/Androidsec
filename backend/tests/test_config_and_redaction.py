from app.core.config import Settings, get_settings
from app.core.constants import GROQ_DEFAULT_MODEL
from app.core.redaction import redact


def test_groq_model_is_fixed_and_gomobsec_base_url_is_configurable(monkeypatch):
    monkeypatch.setenv("GROQ_MODEL", "some-other-model")
    monkeypatch.setenv("GOMOBSEC_BASE_URL", "https://api.gomobsec.example")
    assert GROQ_DEFAULT_MODEL == "openai/gpt-oss-20b"
    assert get_settings().gomobsec_base_url == "https://api.gomobsec.example"
    assert not hasattr(get_settings(), "groq_model")


def test_missing_keys_mark_services_unconfigured_without_failing_startup():
    settings = get_settings()
    assert settings.groq_configured is False
    assert settings.gomobsec_configured is False
    warnings = settings.validate_runtime()
    assert any("GROQ_API_KEY" in w for w in warnings)
    assert any("GOMOBSEC_API_KEY" in w for w in warnings)


def test_storage_root_only_derives_temporary_directories(tmp_path, monkeypatch):
    for variable in ("STORAGE_ROOT", "UPLOAD_DIR", "EVIDENCE_DIR", "REPORT_DIR"):
        monkeypatch.delenv(variable, raising=False)
    settings = Settings(_env_file=None, storage_root=tmp_path)

    assert settings.upload_dir == tmp_path / "uploads"
    assert settings.evidence_dir == tmp_path / "evidence"
    assert settings.report_dir == tmp_path / "reports"


def test_production_rejects_placeholder_jwt_secret(monkeypatch):
    from app.core.config import get_settings as fresh

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "replace_with_a_long_random_secret_before_running")
    fresh.cache_clear()
    try:
        fresh().validate_runtime()
    except RuntimeError as exc:
        assert "JWT_SECRET_KEY" in str(exc)
    else:
        raise AssertionError("expected RuntimeError")


def test_redaction_removes_common_secrets():
    text = (
        "Authorization: Bearer abc.def.ghi123456\n"
        "Cookie: session=supersecretvalue\n"
        "password=hunter2&user=bob\n"
        "key gsk_abcdefghijklmnopqrstuvwxyz0123\n"
        "url https://alice:pw123@api.example.com/path\n"
    )
    result = redact(text)
    for secret in ("abc.def.ghi123456", "supersecretvalue", "hunter2", "gsk_abcdefghij", "pw123"):
        assert secret not in result
    assert "user=bob" in result
