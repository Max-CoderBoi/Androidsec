import json
from types import SimpleNamespace

import pytest

from app.core.constants import GROQ_DEFAULT_MODEL
from app.services.groq_service import GroqRemediationService, RemediationError, build_messages, parse_output

VALID = {
    "summary": "Cleartext HTTP is permitted for the API host.",
    "why_it_matters": "Traffic can be read or modified on the network.",
    "potential_impact": "Credentials could be exposed on untrusted networks.",
    "recommended_fixes": ["Require HTTPS via network security config."],
    "verification_steps": ["Confirm no http:// URLs remain in the manifest config."],
    "code_example": None,
    "limitations": "Based on scanner output and supplied notes only.",
}


class FakeCompletions:
    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.behaviour, Exception):
            raise self.behaviour
        content = self.behaviour
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def _service(behaviour, api_key="gsk_test_key_value_1234567890"):
    completions = FakeCompletions(behaviour)
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    service = GroqRemediationService(api_key=api_key, timeout=5, client_factory=lambda k, t: client)
    return service, completions


FINDING = {"title": "Cleartext traffic", "severity": "High", "category": "Network", "description": "d",
            "component": None, "file_path": None, "endpoint": "api.example.com", "evidence_summary": "",
            "verification_status": "unreviewed"}


def test_missing_key_is_reported_without_calling_provider():
    service, completions = _service(json.dumps(VALID), api_key="")
    with pytest.raises(RemediationError) as info:
        service.generate(FINDING, [])
    assert info.value.code == "not_configured"
    assert "GROQ_API_KEY" in info.value.message
    assert completions.calls == []


def test_success_returns_validated_advisory_output_with_fixed_model():
    service, completions = _service(json.dumps(VALID))
    result = service.generate(FINDING, [])
    assert result["model_name"] == GROQ_DEFAULT_MODEL
    assert result["advisory"] is True
    assert completions.calls[0]["model"] == GROQ_DEFAULT_MODEL
    assert completions.calls[0]["temperature"] == 0.2
    assert completions.calls[0]["max_tokens"] == 1400
    assert "max_completion_tokens" not in completions.calls[0]
    assert result["recommended_fixes"] == VALID["recommended_fixes"]


def test_prompt_is_redacted_and_marks_evidence_untrusted():
    finding = dict(FINDING, description="Leaked Authorization: Bearer abc123secrettoken and password=hunter2")
    messages = build_messages(finding, [])
    text = json.dumps(messages)
    assert "abc123secrettoken" not in text
    assert "hunter2" not in text
    assert "untrusted" in messages[0]["content"] or "untrusted" in messages[1]["content"]


def test_prompt_uses_static_scan_and_provider_validation_context():
    finding = dict(FINDING, provider_analysis={
        "ai_analysis": "A scanner detected a key: password=hunter2",
        "agent_validation_status": "FAIL",
        "agent_validation_note": "The value was redacted and requires analyst confirmation.",
    })
    scan_context = {
        "analysis_mode": "static",
        "application": {"package_name": "com.example.app", "version_name": "1.2"},
        "normalized_summary": {"finding_count": 91, "severity_counts": {"High": 3}},
    }

    messages = build_messages(finding, [], scan_context)
    prompt = messages[1]["content"]
    payload = json.loads(prompt.split("\n\n", 1)[1])

    assert "did not run the app" in payload["analysis_scope"]
    assert "runtime/device tests" in payload["analysis_scope"]
    assert payload["scan_context"]["application"]["package_name"] == "com.example.app"
    assert payload["finding"]["provider_analysis"]["agent_validation_status"] == "FAIL"
    assert "hunter2" not in prompt


@pytest.mark.parametrize("exc_name,expected", [
    ("AuthenticationError", "invalid_key"),
    ("APITimeoutError", "timeout"),
    ("APIConnectionError", "provider_unreachable"),
])
def test_provider_errors_map_to_clear_codes(exc_name, expected):
    import groq

    exc_class = getattr(groq, exc_name)
    if exc_name == "AuthenticationError":
        import httpx

        error = exc_class("bad", response=httpx.Response(401, request=httpx.Request("POST", "https://x")), body=None)
    elif exc_name == "APITimeoutError":
        import httpx

        error = exc_class(request=httpx.Request("POST", "https://x"))
    else:
        import httpx

        error = exc_class(request=httpx.Request("POST", "https://x"))
    service, _ = _service(error)
    with pytest.raises(RemediationError) as info:
        service.generate(FINDING, [])
    assert info.value.code == expected
    if expected == "invalid_key":
        assert "project-root .env" in info.value.message
        assert "GoMobSec API key" in info.value.message


def test_rate_limit_respects_retry_after():
    import groq
    import httpx

    response = httpx.Response(429, headers={"retry-after": "12"}, request=httpx.Request("POST", "https://x"))
    error = groq.RateLimitError("limited", response=response, body=None)
    service, _ = _service(error)
    with pytest.raises(RemediationError) as info:
        service.generate(FINDING, [])
    assert info.value.code == "rate_limited"
    assert info.value.retry_after == 12.0


def test_malformed_output_is_rejected():
    service, _ = _service("this is not json")
    with pytest.raises(RemediationError) as info:
        service.generate(FINDING, [])
    assert info.value.code == "malformed_output"
    assert "invalid JSON" in info.value.message


def test_bad_request_includes_redacted_provider_detail():
    import groq
    import httpx

    secret = "gsk_" + ("a" * 24)
    body = {"error": {"message": f"Unsupported response option; key={secret}"}}
    request = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    response = httpx.Response(400, json=body, request=request)
    error = groq.APIStatusError("bad request", response=response, body=body)
    service, _ = _service(error)

    with pytest.raises(RemediationError) as info:
        service.generate(FINDING, [])

    assert info.value.code == "provider_error"
    assert "HTTP 400" in info.value.message
    assert "Unsupported response option" in info.value.message
    assert secret not in info.value.message
    assert "REDACTED" in info.value.message


def test_empty_provider_completion_has_specific_error():
    service, _ = _service(None)
    with pytest.raises(RemediationError) as info:
        service.generate(FINDING, [])
    assert info.value.code == "empty_output"
    assert "no text" in info.value.message


def test_schema_violation_is_rejected():
    bad = dict(VALID, recommended_fixes=[])
    with pytest.raises(RemediationError) as info:
        parse_output(json.dumps(bad))
    assert info.value.code == "schema_violation"
    assert "recommended_fixes: too_short" in info.value.message
