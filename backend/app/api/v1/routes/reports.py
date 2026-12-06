"""Reports, dashboard aggregates and system/configuration status."""

import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from pymongo.database import Database

from app.api.deps import envelope, get_current_user, load_scan_for_user, paginate_meta
from app.core.config import get_settings
from app.core.constants import GROQ_DEFAULT_MODEL, SEVERITIES
from app.core.errors import conflict, not_found
from app.db.mongo import get_db, parse_object_id, serialize
from app.services.gridfs_storage import delete_file, open_download_stream, stream_in
from app.services.gomobsec_service import GoMobSecClient
from app.services.report_service import build_report

router = APIRouter(tags=["reports", "dashboard", "system"])

TOOL_VERSIONS = {"AndroidSec": "0.1.0", "FastAPI": "0.115.6"}


@router.post("/scans/{scan_id}/reports", status_code=201, summary="Generate a PDF report for a scan")
def create_report(scan_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    scan = load_scan_for_user(db, user, scan_id)
    if scan["status"] != "completed":
        raise conflict("Reports can be generated only after a completed static scan.", "invalid_state")
    settings = get_settings()
    findings = [serialize(f) for f in db.findings.find({"scan_id": scan_id})]
    evidence = [serialize(e) for e in db.evidence.find({"scan_id": scan_id})]
    correlations = [serialize(c) for c in db.correlations.find({"scan_id": scan_id, "status": {"$ne": "rejected"}})]
    remediations: dict[str, dict] = {}
    for finding in findings:
        latest = db.remediations.find_one({"finding_id": finding["id"], "status": "generated"}, sort=[("created_at", -1)])
        if latest:
            remediations[finding["id"]] = {**serialize(latest)["response"], "model_name": latest["model_name"],
                                           "generated_at": latest["generated_at"].isoformat(),
                                           "finding_title": finding["title"], "severity": finding.get("severity")}

    report_filename = f"androidsec-report-{scan_id[-8:]}.pdf"
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(suffix=".pdf", dir=settings.report_dir)
    os.close(descriptor)
    path = Path(temp_name)
    gridfs_id = None
    try:
        build_report(path, {**serialize(scan), "original_filename": scan["original_filename"]}, findings,
                     evidence, correlations, remediations, TOOL_VERSIONS)
        with path.open("rb") as source:
            gridfs_id, digest, size = stream_in(
                db, source, None, kind="reports", original_name=report_filename,
            )
        report = {
            "scan_id": scan_id, "report_filename": report_filename,
            "storage_path": gridfs_id, "sha256": digest, "size_bytes": size,
            "created_at": datetime.now(timezone.utc), "created_by": user["id"],
        }
        inserted = db.reports.insert_one(report)
    except BaseException:
        delete_file(db, gridfs_id, "reports")
        raise
    finally:
        path.unlink(missing_ok=True)
    return envelope(_public_report(db.reports.find_one({"_id": inserted.inserted_id})))


def _public_report(doc: dict) -> dict:
    out = serialize(doc)
    out.pop("storage_path", None)
    return out


@router.get("/reports", summary="List generated reports")
def list_reports(page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                 user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    query: dict = {"created_by": user["id"]}
    total = db.reports.count_documents(query)
    cursor = db.reports.find(query).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size)
    return envelope([_public_report(d) for d in cursor], paginate_meta(page, page_size, total))


@router.get("/reports/{report_id}/download", summary="Download a generated PDF report")
def download_report(report_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)):
    doc = db.reports.find_one({"_id": parse_object_id(report_id, "report id")})
    if not doc:
        raise not_found("Report not found.", "report_not_found")
    if doc.get("created_by") != user["id"]:
        raise not_found("Report not found.", "report_not_found")
    try:
        file_stream = open_download_stream(db, doc.get("storage_path", ""), "reports")
    except FileNotFoundError:
        raise not_found("Report file is no longer available.", "report_file_missing")

    def content():
        try:
            while chunk := file_stream.read(1024 * 1024):
                yield chunk
        finally:
            file_stream.close()

    return StreamingResponse(
        content(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{doc["report_filename"]}"'},
    )


@router.get("/dashboard/summary", summary="Aggregate statistics from stored data")
def dashboard_summary(days: int | None = Query(None, ge=1, le=365), user: dict = Depends(get_current_user),
                      db: Database = Depends(get_db)) -> dict:
    scan_query: dict = {"user_id": user["id"]}
    if days:
        scan_query["created_at"] = {"$gte": datetime.now(timezone.utc) - timedelta(days=days)}
    scan_ids = [str(s["_id"]) for s in db.scans.find(scan_query, {"_id": 1})]
    finding_query = {"scan_id": {"$in": scan_ids}}

    status_counts = {doc["_id"]: doc["count"] for doc in db.scans.aggregate(
        [{"$match": scan_query}, {"$group": {"_id": "$status", "count": {"$sum": 1}}}])}
    severity_counts = {sev: 0 for sev in SEVERITIES}
    for doc in db.findings.aggregate([{"$match": finding_query}, {"$group": {"_id": "$severity", "count": {"$sum": 1}}}]):
        severity_counts[doc["_id"]] = doc["count"]
    categories = [{"category": d["_id"], "count": d["count"]} for d in db.findings.aggregate([
        {"$match": finding_query}, {"$group": {"_id": "$category", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}, {"$limit": 5}])]
    recent = [
        {"id": str(s["_id"]), "original_filename": s["original_filename"], "status": s["status"],
         "created_at": s["created_at"].isoformat(), "package_name": s.get("package_name")}
        for s in db.scans.find(scan_query).sort("created_at", -1).limit(5)
    ]
    return envelope({
        "total_scans": sum(status_counts.values()),
        "completed_scans": status_counts.get("completed", 0),
        "open_findings": db.findings.count_documents({**finding_query, "verification_status": {"$in": ["unreviewed", "needs_review"]}}),
        "confirmed_findings": db.findings.count_documents({**finding_query, "verification_status": "confirmed"}),
        "correlated_relationships": db.correlations.count_documents({"scan_id": {"$in": scan_ids}, "status": {"$ne": "rejected"}}),
        "generated_remediations": db.remediations.count_documents({"scan_id": {"$in": scan_ids}, "status": "generated"}),
        "scan_status_counts": status_counts,
        "severity_counts": severity_counts,
        "top_categories": categories,
        "recent_scans": recent,
    })


@router.get("/system/ai-status", summary="AI configuration status (never reveals the key)")
def ai_status(user: dict = Depends(get_current_user)) -> dict:
    settings = get_settings()
    return envelope({"configured": settings.groq_configured, "model": GROQ_DEFAULT_MODEL})


@router.get("/system/status", summary="Connectivity and configuration status")
def system_status(user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    settings = get_settings()
    database_ok = True
    try:
        db.client.admin.command("ping")
    except Exception:  # noqa: BLE001
        database_ok = False
    gomobsec_reachable = False
    if settings.gomobsec_configured:
        try:
            with GoMobSecClient() as client:
                gomobsec_reachable = client.is_reachable()
        except Exception:  # noqa: BLE001
            gomobsec_reachable = False
    return envelope({
        "database": {"configured": settings.mongo_configured, "reachable": database_ok},
        "gomobsec": {
            "configured": settings.gomobsec_configured,
            "reachable": gomobsec_reachable,
            "base_url": settings.gomobsec_base_url,
            "enabled": settings.gomobsec_enabled,
        },
        "groq": {"configured": settings.groq_configured, "model": GROQ_DEFAULT_MODEL},
        "storage": {"max_apk_mb": settings.max_apk_size_mb, "max_evidence_mb": settings.max_evidence_size_mb},
    })
