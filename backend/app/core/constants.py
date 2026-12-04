"""Centralised, non-secret constants. Intentionally NOT read from environment variables."""

GROQ_DEFAULT_MODEL = "openai/gpt-oss-20b"

REMEDIATION_PROMPT_VERSION = "remediation-v2-static-context"
CORRELATION_RULESET_VERSION = "correlation-v1"

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
VERIFICATION_STATUSES = ("unreviewed", "needs_review", "confirmed", "false_positive")
CORRELATION_STATUSES = ("suggested", "accepted", "rejected", "needs_review")
EVIDENCE_TYPES = (
    "frida_log",
    "burp_request",
    "burp_response",
    "screenshot",
    "manual_observation",
    "other",
)
SCAN_STATUSES = ("uploaded", "queued", "running", "completed", "failed", "cancelled")

ALLOWED_EVIDENCE_EXTENSIONS = {".txt", ".log", ".json", ".har", ".md", ".png", ".jpg", ".jpeg"}
TEXT_EVIDENCE_EXTENSIONS = {".txt", ".log", ".json", ".har", ".md"}
