"""Dynamic evidence routes: analyst-entered observations with optional permitted file attachments.

No route executes Frida scripts or shell commands. Evidence stays an analyst observation until reviewed.
"""

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from pymongo.database import Database

from app.api.deps import envelope, get_current_user, load_scan_for_user, paginate_meta
from app.core.config import get_settings
from app.core.constants import EVIDENCE_TYPES, TEXT_EVIDENCE_EXTENSIONS
from app.core.errors import bad_request, not_found
from app.core.redaction import redact, truncate
from app.db.mongo import get_db, parse_object_id, serialize
from app.services.gridfs_storage import delete_file, stream_in
from app.services.storage import (check_evidence_extension, safe_original_name, stream_to_file,
                                  validate_evidence_content)

router = APIRouter(tags=["evidence"])

OBSERVED_BEHAVIOURS = (
    "cleartext_traffic",
    "unauthorized_component_access",
    "sensitive_value_exposed",
    "auth_bypass_or_weakness",
    "other",
)


def _public(doc: dict) -> dict:
    out = serialize(doc)
    out.pop("storage_path", None)
    return out


@router.post("/scans/{scan_id}/evidence", status_code=201, summary="Add dynamic evidence to a scan")
def add_evidence(
    scan_id: str,
    type: str = Form(...),
    title: str = Form(..., min_length=1, max_length=200),
    notes: str = Form("", max_length=4000),
    observed_behavior: str | None = Form(None),
    observed_at: str | None = Form(None),
    source_tool: str = Form("manual", max_length=40),
    finding_id: str | None = Form(None),
    host: str | None = Form(None, max_length=255),
    endpoint: str | None = Form(None, max_length=500),
    component: str | None = Form(None, max_length=255),
    app_file_path: str | None = Form(None, max_length=500),
    method: str | None = Form(None, max_length=10),
    file: UploadFile | None = File(None),
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    settings = get_settings()
    scan = load_scan_for_user(db, user, scan_id)
    if type not in EVIDENCE_TYPES:
        raise bad_request("Unknown evidence type.", "invalid_evidence_type")
    if observed_behavior and observed_behavior not in OBSERVED_BEHAVIOURS:
        raise bad_request("Unknown observed behaviour.", "invalid_observation")
    if finding_id:
        finding = db.findings.find_one({"_id": parse_object_id(finding_id, "finding id")})
        if not finding or finding["scan_id"] != str(scan["_id"]):
            raise not_found("Finding not found in this scan.", "finding_not_found")
    timestamp = datetime.now(timezone.utc)
    if observed_at:
        try:
            timestamp = datetime.fromisoformat(observed_at)
        except ValueError:
            raise bad_request("observed_at must be an ISO 8601 timestamp.", "invalid_timestamp") from None

    doc: dict = {
        "scan_id": scan_id, "finding_id": finding_id, "type": type,
        "title": redact(title.strip()), "notes": redact(notes), "observed_behavior": observed_behavior,
        "observed_at": timestamp, "source_tool": source_tool, "host": (host or "").strip() or None,
        "endpoint": (endpoint or "").strip() or None, "component": (component or "").strip() or None,
        "app_file_path": (app_file_path or "").strip() or None, "method": (method or "").strip().upper() or None,
        "storage_path": None, "original_filename": None, "size_bytes": None, "sha256": None,
        "excerpt": "", "author_id": user["id"], "created_at": timestamp,
    }

    stored_gridfs_id = None
    if file and file.filename:
        extension = check_evidence_extension(file.filename)
        settings.evidence_dir.mkdir(parents=True, exist_ok=True)
        descriptor, temp_name = tempfile.mkstemp(suffix=extension, dir=settings.evidence_dir)
        os.close(descriptor)
        stored = Path(temp_name)
        try:
            stream_to_file(file.file, stored, settings.max_evidence_bytes)
            if extension in TEXT_EVIDENCE_EXTENSIONS:
                text = stored.read_text(encoding="utf-8", errors="replace")
                redacted = redact(text)
                stored.write_text(redacted, encoding="utf-8")
                doc["excerpt"] = truncate(redacted, 2000)
            else:
                validate_evidence_content(stored, extension)
            with stored.open("rb") as source:
                stored_gridfs_id, digest, size = stream_in(
                    db,
                    source,
                    None,
                    kind="evidence",
                    original_name=safe_original_name(file.filename),
                )
            doc.update({"storage_path": stored_gridfs_id, "original_filename": safe_original_name(file.filename),
                        "size_bytes": size, "sha256": digest})
        except BaseException:
            delete_file(db, stored_gridfs_id, "evidence")
            raise
        finally:
            stored.unlink(missing_ok=True)

    try:
        inserted = db.evidence.insert_one(doc)
    except BaseException:
        delete_file(db, stored_gridfs_id, "evidence")
        raise
    return envelope(_public(db.evidence.find_one({"_id": inserted.inserted_id})))


@router.get("/scans/{scan_id}/evidence", summary="List evidence for a scan")
def list_evidence(
    scan_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    load_scan_for_user(db, user, scan_id)
    total = db.evidence.count_documents({"scan_id": scan_id})
    cursor = db.evidence.find({"scan_id": scan_id}).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size)
    return envelope([_public(d) for d in cursor], paginate_meta(page, page_size, total))


def _load_evidence(db: Database, user: dict, evidence_id: str) -> dict:
    doc = db.evidence.find_one({"_id": parse_object_id(evidence_id, "evidence id")})
    if not doc:
        raise not_found("Evidence not found.", "evidence_not_found")
    load_scan_for_user(db, user, doc["scan_id"])
    return doc


@router.get("/evidence/{evidence_id}", summary="Evidence detail")
def get_evidence(evidence_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    return envelope(_public(_load_evidence(db, user, evidence_id)))


@router.delete("/evidence/{evidence_id}", summary="Delete evidence and its stored file")
def delete_evidence(evidence_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    doc = _load_evidence(db, user, evidence_id)
    delete_file(db, doc.get("storage_path"), "evidence")
    db.evidence.delete_one({"_id": doc["_id"]})
    return envelope({"deleted": True, "id": evidence_id})
