"""Normalize GoMobSec findings into AndroidSec's provider-independent record shape."""

import hashlib
import json
import re
from typing import Any

from app.core.constants import SEVERITIES
from app.core.redaction import redact, truncate

_SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "error": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "warning": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
    "note": "Informational",
}
_DESCRIPTION_LIMIT = 4000


def map_severity(raw: Any) -> str | None:
    return _SEVERITY_MAP.get(str(raw or "").strip().lower())


def normalize_title(title: str) -> str:
    return re.sub(r"\s+", " ", title or "").strip().lower()


def fingerprint(
    scan_id: str,
    category: str,
    title: str,
    component: str | None,
    file_path: str | None,
    endpoint: str | None,
    rule_id: str | None,
) -> str:
    parts = [
        scan_id,
        normalize_title(category),
        normalize_title(title),
        (component or "").strip().lower(),
        (file_path or "").strip().lower(),
        (endpoint or "").strip().lower(),
        (rule_id or "").strip().lower(),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _value(item: dict, *keys: str) -> Any:
    for key in keys:
        value = item.get(key)
        if value is not None and value != "":
            return value
    return None


def _text(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value or "")


def _provider_analysis(raw: dict) -> dict[str, Any]:
    text_fields = {
        "ai_analysis": 2400,
        "ai_reason": 500,
        "ai_confidence": 500,
        "ai_exploitability": 600,
        "agent_validation_status": 80,
        "agent_validation_note": 700,
        "agent_remediation": 1600,
        "agent_executive_summary": 500,
        "agent_narrative": 900,
        "cvss_vector": 200,
        "cvss_v31_vector": 200,
        "owasp_top10": 100,
        "location": 300,
        "module": 80,
        "finding_class": 80,
        "status": 80,
    }
    context: dict[str, Any] = {}
    for key, limit in text_fields.items():
        value = raw.get(key)
        if value is not None and value != "":
            context[key] = truncate(redact(_text(value)), limit)

    for key in ("agent_verified", "agent_review_required"):
        if isinstance(raw.get(key), bool):
            context[key] = raw[key]
    for key in ("agent_validation_confidence", "ai_false_positive_confidence"):
        value = raw.get(key)
        if isinstance(value, (int, float)):
            context[key] = value

    for key, limit, count in (
        ("agent_validation_issues", 300, 5),
        ("ai_attack_chains", 500, 3),
    ):
        value = raw.get(key)
        if isinstance(value, list):
            context[key] = [truncate(redact(_text(item)), limit) for item in value[:count]]

    standard = raw.get("standard")
    if isinstance(standard, dict):
        mapped = {
            key: truncate(redact(_text(standard[key])), 180)
            for key in ("catalog_id", "maswe", "maswe_title", "kind")
            if standard.get(key) not in (None, "")
        }
        if mapped:
            context["standard"] = mapped
    return context


def _base_finding(scan_id: str, **fields: Any) -> dict:
    title = redact(fields.pop("title"))[:300]
    category = fields.pop("category", "General")
    severity = fields.pop("severity")
    assert severity in SEVERITIES
    component = fields.pop("component", None)
    file_path = fields.pop("file_path", None)
    endpoint = fields.pop("endpoint", None)
    rule_id = fields.pop("rule_id", None)
    section = fields.pop("section", None)
    description = truncate(redact(fields.pop("description", "")), _DESCRIPTION_LIMIT)
    recommendation = truncate(redact(fields.pop("recommendation", "")), _DESCRIPTION_LIMIT)
    evidence = truncate(redact(fields.pop("evidence_summary", "")), 500)
    cvss_score = fields.pop("cvss_score", None)
    return {
        "scan_id": scan_id,
        "fingerprint": fingerprint(scan_id, category, title, component, file_path, endpoint, rule_id),
        "title": title,
        "description": description,
        "recommendation": recommendation,
        "reference": fields.pop("reference", None),
        "severity": severity,
        "cvss_score": cvss_score,
        "confidence": fields.pop("confidence", None),
        "source": "GoMobSec",
        "category": str(category)[:120],
        "masvs_category": fields.pop("masvs_category", None),
        "cwe": fields.pop("cwe", None),
        "owasp_mobile": fields.pop("owasp_mobile", None),
        "file_path": file_path,
        "line_number": fields.pop("line_number", None),
        "component": component,
        "endpoint": endpoint,
        "evidence_summary": evidence,
        "provider_analysis": fields.pop("provider_analysis", {}),
        "provider_ref": {"section": section, "rule_id": rule_id},
        "verification_status": "unreviewed",
        "verification_note": "",
        "reviewed_by": None,
        "reviewed_at": None,
    }


def normalize_gomobsec_findings(scan_id: str, findings: list[Any]) -> list[dict]:
    normalized: list[dict] = []
    for raw in findings:
        if not isinstance(raw, dict):
            continue
        raw_location = raw.get("location")
        location = raw_location if isinstance(raw_location, dict) else {}
        severity = map_severity(_value(raw, "severity", "risk", "level"))
        title = _value(raw, "title", "name", "rule_name", "finding")
        if severity is None or not title:
            continue

        category = _value(raw, "category", "type", "analysis_type") or "General"
        component = _value(raw, "component", "affected_component", "package_name")
        file_path = _value(raw, "file_path", "path", "source_file", "file") or _value(
            location, "file_path", "path", "file"
        )
        if isinstance(raw_location, str):
            file_path = file_path or raw_location
        endpoint = _value(raw, "endpoint", "url", "host")
        line_number = _value(raw, "line_number", "line") or _value(location, "line_number", "line")
        cvss_score = _value(raw, "cvss_score", "cvss")
        if isinstance(cvss_score, dict):
            cvss_score = cvss_score.get("score")

        normalized.append(_base_finding(
            scan_id,
            title=_text(title),
            description=_text(_value(raw, "description", "details", "summary")),
            recommendation=_text(_value(raw, "remediation", "recommendation", "solution", "fix")),
            reference=_value(raw, "reference", "reference_url", "url"),
            severity=severity,
            cvss_score=cvss_score,
            confidence=_value(raw, "confidence"),
            category=_text(category),
            section=_text(category),
            rule_id=_text(_value(raw, "rule_id", "check_id", "rule", "id")) or None,
            masvs_category=_value(raw, "masvs_category", "masvs"),
            cwe=_text(_value(raw, "cwe", "cwe_id")) or None,
            owasp_mobile=_value(raw, "owasp_mobile", "owasp_mobile_id"),
            file_path=_text(file_path) or None,
            line_number=line_number,
            component=_text(component) or None,
            endpoint=_text(endpoint) or None,
            evidence_summary=_text(_value(raw, "evidence", "evidence_summary", "code_snippet")),
            provider_analysis=_provider_analysis(raw),
        ))
    return normalized
