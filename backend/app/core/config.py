"""Typed settings loaded from the root .env file."""

import tempfile
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[3]
PLACEHOLDER_SECRET = "replace_with_a_long_random_secret_before_running"
TEMP_STORAGE_ROOT = Path(tempfile.gettempdir()) / "androidsec"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT_DIR / ".env", extra="ignore")

    app_name: str = "AndroidSec"
    app_env: str = "development"
    log_level: str = "INFO"

    backend_host: str = "127.0.0.1"
    backend_port: int = 8001
    frontend_origin: str = "http://localhost:3000"

    mongodb_uri: str = ""
    mongodb_database: str = "androidsec"

    jwt_secret_key: str = PLACEHOLDER_SECRET
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    groq_api_key: str = ""
    groq_timeout_seconds: float = Field(default=30.0, gt=0, le=120)

    gomobsec_base_url: str = "https://gomobsec.ai"
    gomobsec_api_key: str = ""
    gomobsec_timeout: float = Field(default=30.0, gt=0, le=300)
    gomobsec_enabled: bool = True

    @field_validator("gomobsec_base_url", mode="before")
    @classmethod
    def _validate_gomobsec_base_url(cls, value: str) -> str:
        value = str(value or "").strip().rstrip("/")
        if not value:
            raise ValueError("GOMOBSEC_BASE_URL must be an HTTPS base URL.")
        from urllib.parse import urlsplit
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("GOMOBSEC_BASE_URL must be an HTTPS base URL without credentials, query, or fragment.")
        return value

    storage_root: Path = TEMP_STORAGE_ROOT
    upload_dir: Path = TEMP_STORAGE_ROOT / "uploads"
    evidence_dir: Path = TEMP_STORAGE_ROOT / "evidence"
    report_dir: Path = TEMP_STORAGE_ROOT / "reports"
    max_apk_size_mb: int = Field(default=100, gt=0)
    max_evidence_size_mb: int = Field(default=15, gt=0)

    @model_validator(mode="before")
    @classmethod
    def _derive_temp_paths(cls, values: dict) -> dict:
        if isinstance(values, dict) and "storage_root" in values:
            root = Path(values["storage_root"])
            values.setdefault("upload_dir", root / "uploads")
            values.setdefault("evidence_dir", root / "evidence")
            values.setdefault("report_dir", root / "reports")
        return values

    @field_validator("upload_dir", "evidence_dir", "report_dir", "storage_root", mode="before")
    @classmethod
    def _resolve_paths(cls, value: str | Path) -> Path:
        path = Path(value)
        return path if path.is_absolute() else (ROOT_DIR / path).resolve()

    @property
    def mongo_configured(self) -> bool:
        return bool(self.mongodb_uri) and "<username>" not in self.mongodb_uri

    @property
    def groq_configured(self) -> bool:
        return bool(self.groq_api_key.strip())

    @property
    def gomobsec_configured(self) -> bool:
        return self.gomobsec_enabled and bool(self.gomobsec_api_key.strip()) and bool(self.gomobsec_base_url.strip())

    @property
    def jwt_secret_is_weak(self) -> bool:
        return self.jwt_secret_key == PLACEHOLDER_SECRET or len(self.jwt_secret_key) < 32

    @property
    def max_apk_bytes(self) -> int:
        return self.max_apk_size_mb * 1024 * 1024

    @property
    def max_evidence_bytes(self) -> int:
        return self.max_evidence_size_mb * 1024 * 1024

    def validate_runtime(self) -> list[str]:
        """Return human-readable warnings. Raises only for an unsafe production configuration."""
        warnings: list[str] = []
        if self.jwt_secret_is_weak:
            if self.app_env == "production":
                raise RuntimeError("JWT_SECRET_KEY must be set to a random value of 32+ characters in production.")
            warnings.append("JWT_SECRET_KEY is a placeholder or too short; set a random value in .env.")
        if not self.mongo_configured:
            warnings.append("MONGODB_URI is not configured; database-backed endpoints will fail.")
        if not self.groq_configured:
            warnings.append("GROQ_API_KEY is not configured; AI remediation is disabled.")
        if not self.gomobsec_enabled:
            warnings.append("GOMOBSEC_ENABLED is false; provider scans are disabled.")
        elif not self.gomobsec_api_key:
            warnings.append("GOMOBSEC_API_KEY is not configured; provider scans will fail until it is set.")
        return warnings


@lru_cache
def get_settings() -> Settings:
    return Settings()
