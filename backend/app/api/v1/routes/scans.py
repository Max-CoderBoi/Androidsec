"""Scan routes: APK upload, listing, detail, retry, status polling and deletion."""

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Query, UploadFile
from pymongo.database import Database

from app.api.deps import envelope, get_current_user, load_scan_for_user, paginate_meta
from app.api.v1.routes.findings import list_findings_for_scan
from app.core.config import get_settings
from app.core.constants import SCAN_STATUSES
from app.core.errors import AppError, bad_request, conflict
from app.core.security import scan_limiter
from app.db.mongo import get_db, parse_object_id, serialize
from app.services.gridfs_storage import delete_file, download_to_tempfile, file_exists, stream_in
from app.services.scan_service import run_provider_scan
from app.services.storage import safe_original_name, validate_apk

router = APIRouter(prefix="/scans", tags=["scans"])

_STATUS_TEXT = {
    "uploaded": "APK stored. Waiting to start static analysis.",
    "queued": "Queued for static analysis.",
    "running": "Analysis in progress with GoMobSec.",
    "completed": "GoMobSec analysis completed.",
    "failed": "GoMobSec analysis failed. You can retry without re-uploading.",
    "cancelled": "Scan cancelled.",
}


def _public_scan(doc: dict) -> dict:
    scan = serialize(doc)
    scan.pop("storage_path", None)
    scan.pop("provider_report_path", None)
    scan.pop("mobsf_report_path", None)
    if isinstance(scan.get("raw_report_metadata"), dict):
        scan["raw_report_metadata"].pop("report_path", None)
    scan["status_message"] = _STATUS_TEXT.get(scan.get("status", ""), "")
    return scan


def _schedule_static_scan(background: BackgroundTasks, db: Database, scan_id: str) -> None:
    db.scans.update_one({"_id": parse_object_id(scan_id)}, {"$set": {"status": "queued", "updated_at": datetime.now(timezone.utc)}})
    background.add_task(run_provider_scan, db, scan_id)


@router.post("", status_code=202, summary="Upload an APK and create a scan")
def create_scan(
    background: BackgroundTasks,
    file: UploadFile = File(...),
    scan_mode: Literal["static"] = Form("static"),
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    settings = get_settings()
    original = safe_original_name(file.filename, "upload.apk")
    if not original.lower().endswith(".apk"):
        raise AppError(422, "invalid_extension", "Only .apk files can be uploaded.")
    retry = scan_limiter.check(f"scan:{user['id']}")
    if retry is not None:
        raise AppError(
            429,
            "rate_limited",
            "Too many scan submissions. Wait before submitting another APK.",
            headers={"Retry-After": str(int(retry) + 1)},
        )

    stored_id, sha256, size = stream_in(
        db, file.file, settings.max_apk_bytes, kind="apks", original_name=original,
    )
    validation_path = None
    try:
        validation_path = download_to_tempfile(db, stored_id, "apks", settings.upload_dir)
        validate_apk(Path(validation_path))
    except BaseException:
        delete_file(db, stored_id, "apks")
        raise
    finally:
        if validation_path:
            os.unlink(validation_path)

    existing = db.scans.find_one({"sha256": sha256, "user_id": user["id"]})
    if existing:
        delete_file(db, stored_id, "apks")
        raise conflict(
            f"This APK was already uploaded (existing scan {existing['_id']}). Open that scan instead.",
            code="duplicate_apk",
        )

    now = datetime.now(timezone.utc)
    doc = {
        "user_id": user["id"],
        "original_filename": original,
        "storage_path": stored_id,
        "size_bytes": size,
        "sha256": sha256,
        "provider": "gomobsec",
        "provider_scan_id": None,
        "analysis_type": scan_mode,
        "provider_status": None,
        "provider_progress": None,
        "package_name": None,
        "version_name": None,
        "app_name": None,
        "provider_report_path": None,
        "status": "uploaded",
        "error_code": None,
        "error_summary": None,
        "summary": {"finding_count": 0, "severity_counts": {}, "tool_versions": {}},
        "created_at": now,
        "updated_at": now,
        "completed_at": None,
    }
    try:
        scan_id = str(db.scans.insert_one(doc).inserted_id)
    except BaseException:
        delete_file(db, stored_id, "apks")
        raise
    _schedule_static_scan(background, db, scan_id)
    return envelope(_public_scan(db.scans.find_one({"_id": parse_object_id(scan_id)})))


@router.get("", summary="List scans (paginated, filterable)")
def list_scans(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str | None = None,
    q: str | None = Query(None, max_length=120),
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    query: dict = {"user_id": user["id"]}
    if status:
        if status not in SCAN_STATUSES:
            raise bad_request("Unknown scan status filter.", "invalid_filter")
        query["status"] = status
    if q:
        pattern = re.escape(q.strip())
        query["$or"] = [{"original_filename": {"$regex": pattern, "$options": "i"}},
                        {"package_name": {"$regex": pattern, "$options": "i"}}]
    total = db.scans.count_documents(query)
    cursor = db.scans.find(query).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size)
    return envelope([_public_scan(d) for d in cursor], paginate_meta(page, page_size, total))


@router.get("/{scan_id}", summary="Scan detail")
def get_scan(scan_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    scan = load_scan_for_user(db, user, scan_id)
    evidence_count = db.evidence.count_documents({"scan_id": scan_id})
    correlation_count = db.correlations.count_documents({"scan_id": scan_id, "status": {"$ne": "rejected"}})
    report = _public_scan(scan)
    report["evidence_count"] = evidence_count
    report["correlation_count"] = correlation_count
    return envelope(report)


@router.get("/{scan_id}/status", summary="Poll scan status")
def scan_status(scan_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    scan = load_scan_for_user(db, user, scan_id)
    return envelope({
        "id": scan_id,
        "status": scan["status"],
        "status_message": _STATUS_TEXT.get(scan["status"], ""),
        "error_code": scan.get("error_code"),
        "error_summary": scan.get("error_summary"),
        "updated_at": scan["updated_at"].isoformat(),
        "terminal": scan["status"] in ("completed", "failed", "cancelled"),
    })


@router.post("/{scan_id}/start", status_code=202, summary="Start or retry GoMobSec analysis")
def start_scan(scan_id: str, background: BackgroundTasks, user: dict = Depends(get_current_user),
               db: Database = Depends(get_db)) -> dict:
    scan = load_scan_for_user(db, user, scan_id)
    if scan["status"] not in ("uploaded", "failed"):
        raise conflict(f"A scan in '{scan['status']}' state cannot be started.", "invalid_state")
    if not file_exists(db, scan["storage_path"], "apks"):
        raise conflict("The stored APK is no longer available. Upload the file again.", "file_missing")
    _schedule_static_scan(background, db, scan_id)
    return envelope(_public_scan(db.scans.find_one({"_id": scan["_id"]})))


@router.get("/{scan_id}/findings", summary="Findings for one scan")
def scan_findings(
    scan_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: str | None = None,
    category: str | None = None,
    source: str | None = None,
    verification_status: str | None = None,
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    load_scan_for_user(db, user, scan_id)
    return list_findings_for_scan(db, scan_id, page, page_size, severity, category, source, verification_status)


@router.delete("/{scan_id}", summary="Delete a scan and its stored files")
def delete_scan(scan_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    scan = load_scan_for_user(db, user, scan_id)
    if scan["status"] == "running":
        raise conflict("A running scan cannot be deleted yet.", "invalid_state")
    delete_file(db, scan.get("storage_path"), "apks")
    for evidence in db.evidence.find({"scan_id": scan_id}):
        delete_file(db, evidence.get("storage_path"), "evidence")
    for report in db.reports.find({"scan_id": scan_id}):
        delete_file(db, report.get("storage_path"), "reports")
    delete_file(db, scan.get("provider_report_path"), "provider_reports")

    finding_ids = [str(f["_id"]) for f in db.findings.find({"scan_id": scan_id}, {"_id": 1})]
    db.remediations.delete_many({"finding_id": {"$in": finding_ids}})
    db.evidence.delete_many({"scan_id": scan_id})
    db.correlations.delete_many({"scan_id": scan_id})
    db.reports.delete_many({"scan_id": scan_id})
    db.findings.delete_many({"scan_id": scan_id})
    db.scans.delete_one({"_id": scan["_id"]})
    return envelope({"deleted": True, "id": scan_id})
