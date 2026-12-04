"""Findings, analyst verification and AI remediation routes."""

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from pymongo.database import Database

from app.api.deps import envelope, get_current_user, load_finding_for_user, paginate_meta
from app.core.constants import SEVERITIES, VERIFICATION_STATUSES
from app.core.errors import AppError, bad_request, unavailable
from app.core.redaction import redact
from app.core.security import ai_limiter
from app.db.mongo import get_db, parse_object_id, serialize
from app.services.groq_service import GroqRemediationService, RemediationError

router = APIRouter(tags=["findings"])


FINDING_SOURCES = ("GoMobSec", "MobSF", "JADX/manual", "Frida/manual", "Burp/manual")


def _finding_filter(scan_id: str | None, severity: str | None, category: str | None,
                    source: str | None, verification_status: str | None) -> dict:
    """Build a Mongo filter from validated, allow-listed values only (no raw user operators)."""
    query: dict = {}
    if scan_id:
        query["scan_id"] = scan_id
    if severity:
        if severity not in SEVERITIES:
            raise bad_request("Unknown severity filter.", "invalid_filter")
        query["severity"] = severity
    if verification_status:
        if verification_status not in VERIFICATION_STATUSES:
            raise bad_request("Unknown verification filter.", "invalid_filter")
        query["verification_status"] = verification_status
    if category:
        query["category"] = {"$regex": f"^{re.escape(category.strip())}$", "$options": "i"}
    if source:
        if source not in FINDING_SOURCES:
            raise bad_request("Unknown source filter.", "invalid_filter")
        query["source"] = source
    return query


def _public_finding(doc: dict) -> dict:
    return serialize(doc)


def list_findings_for_scan(db: Database, scan_id: str, page: int, page_size: int, severity, category,
                           source, verification_status) -> dict:
    query = _finding_filter(scan_id, severity, category, source, verification_status)
    total = db.findings.count_documents(query)
    cursor = db.findings.find(query).sort("title", 1).skip((page - 1) * page_size).limit(page_size)
    return envelope([_public_finding(d) for d in cursor], paginate_meta(page, page_size, total))


@router.get("/findings", summary="Global findings list (filterable)")
def list_findings(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    scan_id: str | None = None,
    severity: str | None = None,
    category: str | None = Query(None, max_length=120),
    source: str | None = None,
    verification_status: str | None = None,
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    query = _finding_filter(scan_id, severity, category, source, verification_status)
    own_scans = [str(s["_id"]) for s in db.scans.find({"user_id": user["id"]}, {"_id": 1})]
    if scan_id and scan_id not in own_scans:
        return envelope([], paginate_meta(page, page_size, 0))
    if not scan_id:
        query["scan_id"] = {"$in": own_scans}
    total = db.findings.count_documents(query)
    cursor = db.findings.find(query).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size)
    return envelope([_public_finding(d) for d in cursor], paginate_meta(page, page_size, total))


@router.get("/findings/{finding_id}", summary="Finding detail with related correlations")
def get_finding(finding_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    finding, _ = load_finding_for_user(db, user, finding_id)
    related = list(db.correlations.find({"source_finding_ids": finding_id, "status": {"$ne": "rejected"}}))
    latest = db.remediations.find_one({"finding_id": finding_id, "status": "generated"}, sort=[("created_at", -1)])
    data = _public_finding(finding)
    data["related_correlations"] = [serialize(c) for c in related]
    data["latest_remediation"] = _public_remediation(latest) if latest else None
    return envelope(data)


class VerificationUpdate(BaseModel):
    status: str
    note: str = Field(default="", max_length=1000)


@router.patch("/findings/{finding_id}/verification", summary="Analyst review status for a finding")
def update_verification(
    finding_id: str,
    payload: VerificationUpdate,
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    if payload.status not in VERIFICATION_STATUSES:
        raise bad_request("Unknown verification status.", "invalid_status")
    finding, _ = load_finding_for_user(db, user, finding_id)
    now = datetime.now(timezone.utc)
    db.findings.update_one(
        {"_id": finding["_id"]},
        {"$set": {"verification_status": payload.status, "verification_note": redact(payload.note),
                  "reviewed_by": user["id"], "reviewed_at": now, "updated_at": now}},
    )
    return envelope(_public_finding(db.findings.find_one({"_id": finding["_id"]})))


def _public_remediation(doc: dict) -> dict:
    out = serialize(doc)
    out.update(out.pop("response", {}) or {})
    return out


@router.get("/remediations", summary="List AI remediation generated for the current user's findings")
def list_remediations(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    scan_id: str | None = None,
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    scans = list(db.scans.find(
        {"user_id": user["id"]},
        {"_id": 1, "original_filename": 1},
    ))
    scan_ids = [str(scan["_id"]) for scan in scans]
    scan_names = {str(scan["_id"]): scan.get("original_filename", "") for scan in scans}
    if scan_id and scan_id not in scan_names:
        return envelope([], paginate_meta(page, page_size, 0))

    query: dict = {"scan_id": {"$in": scan_ids}, "status": "generated"}
    if scan_id:
        query["scan_id"] = scan_id
    total = db.remediations.count_documents(query)
    records = list(
        db.remediations.find(query)
        .sort("generated_at", -1)
        .skip((page - 1) * page_size)
        .limit(page_size)
    )
    finding_ids = [parse_object_id(record["finding_id"], "finding id") for record in records]
    findings = {
        str(finding["_id"]): finding
        for finding in db.findings.find({"_id": {"$in": finding_ids}})
    }

    items = []
    for record in records:
        item = _public_remediation(record)
        finding = findings.get(item["finding_id"], {})
        item["finding_title"] = finding.get("title", "Finding")
        item["finding_severity"] = finding.get("severity")
        item["finding_category"] = finding.get("category")
        item["finding_description"] = finding.get("description")
        item["scanner_recommendation"] = finding.get("recommendation")
        provider_analysis = finding.get("provider_analysis")
        if isinstance(provider_analysis, dict):
            item["provider_validation_status"] = provider_analysis.get("agent_validation_status")
            item["provider_validation_note"] = provider_analysis.get("agent_validation_note")
        item["scan_filename"] = scan_names.get(item["scan_id"], "")
        items.append(item)
    return envelope(items, paginate_meta(page, page_size, total))


def _ai_scan_context(scan: dict) -> dict:
    provider_summary = scan.get("provider_report_summary") or {}
    return {
        "analysis_mode": scan.get("analysis_type") or "static",
        "application": {
            "package_name": scan.get("package_name"),
            "version_name": scan.get("version_name"),
        },
        "normalized_summary": scan.get("summary") or {},
        "provider_report_summary": provider_summary,
    }


def _related_evidence(db: Database, finding_id: str) -> list[dict]:
    evidence_ids: set[str] = set()
    for correlation in db.correlations.find({"source_finding_ids": finding_id, "status": {"$ne": "rejected"}}):
        evidence_ids.update(correlation.get("evidence_ids", []))
    docs = db.evidence.find({"$or": [{"finding_id": finding_id}, {"_id": {"$in": [parse_object_id(e) for e in evidence_ids]}}]})
    return [serialize(d) for d in docs]


def _generate(db: Database, user: dict, finding_id: str, regenerate: bool) -> dict:
    retry = ai_limiter.check(f"ai:{user['id']}")
    if retry is not None:
        raise AppError(429, "rate_limited", "Too many AI requests. Wait a minute and try again.",
                       headers={"Retry-After": str(int(retry) + 1)})

    finding, scan = load_finding_for_user(db, user, finding_id)
    service = GroqRemediationService()
    if not service.configured:
        raise unavailable(
            "AI remediation is not configured. Add GROQ_API_KEY to the project-root .env file, then restart the API. "
            "AndroidSec uses its built-in default Groq model.",
            code="ai_not_configured",
        )
    if not regenerate:
        existing = db.remediations.find_one({"finding_id": finding_id, "status": "generated"}, sort=[("created_at", -1)])
        if existing:
            return _public_remediation(existing)

    now = datetime.now(timezone.utc)
    try:
        serialized_finding = serialize(finding)
        if serialized_finding is None:
            raise AppError(500, "serialization_failed", "Unable to prepare finding for AI remediation.")
        result = service.generate(
            serialized_finding,
            _related_evidence(db, finding_id),
            _ai_scan_context(scan),
        )
    except RemediationError as exc:
        db.remediations.insert_one({
            "finding_id": finding_id, "scan_id": finding["scan_id"], "status": "failed",
            "error_code": exc.code, "error_summary": exc.message, "model_name": None,
            "prompt_version": None, "response": {}, "review_status": "n/a",
            "created_at": now,
        })
        status_code = {"not_configured": 503, "rate_limited": 429, "timeout": 504}.get(exc.code, 502)
        headers = {"Retry-After": str(int(exc.retry_after) + 1)} if exc.retry_after else None
        raise AppError(status_code, exc.code, exc.message, headers=headers) from None

    response = {k: v for k, v in result.items() if k not in ("model_name", "prompt_version", "advisory")}
    doc = {
        "finding_id": finding_id, "scan_id": finding["scan_id"], "status": "generated",
        "error_code": None, "error_summary": None,
        "model_name": result["model_name"], "prompt_version": result["prompt_version"],
        "response": response, "review_status": "unreviewed", "generated_at": now, "created_at": now,
        "requested_by": user["id"],
    }
    inserted = db.remediations.insert_one(doc)
    return _public_remediation(db.remediations.find_one({"_id": inserted.inserted_id}))


@router.post("/findings/{finding_id}/remediation", summary="Generate AI remediation for one finding")
def create_remediation(finding_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    return envelope(_generate(db, user, finding_id, regenerate=False))


@router.post("/findings/{finding_id}/remediation/regenerate", summary="Regenerate AI remediation")
def regenerate_remediation(finding_id: str, user: dict = Depends(get_current_user),
                           db: Database = Depends(get_db)) -> dict:
    return envelope(_generate(db, user, finding_id, regenerate=True))


@router.get("/findings/{finding_id}/remediation", summary="Latest stored remediation for a finding")
def get_remediation(finding_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    load_finding_for_user(db, user, finding_id)
    latest = db.remediations.find_one({"finding_id": finding_id, "status": "generated"}, sort=[("created_at", -1)])
    return envelope(_public_remediation(latest) if latest else None)
