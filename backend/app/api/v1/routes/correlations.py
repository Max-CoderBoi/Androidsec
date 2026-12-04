"""Correlation routes. Accepting a suggestion records an analyst relationship; it never confirms a finding."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from pymongo.database import Database

from app.api.deps import envelope, get_current_user, load_scan_for_user, paginate_meta
from app.core.constants import CORRELATION_STATUSES
from app.core.errors import bad_request, not_found
from app.core.redaction import redact
from app.db.mongo import get_db, parse_object_id, serialize
from app.services.correlation_service import run_correlation

router = APIRouter(tags=["correlations"])


def _public(doc: dict) -> dict:
    out = serialize(doc)
    out.pop("identity", None)
    return out


@router.post("/scans/{scan_id}/correlate", summary="Run or re-run correlation for a scan")
def correlate(scan_id: str, user: dict = Depends(get_current_user), db: Database = Depends(get_db)) -> dict:
    scan = load_scan_for_user(db, user, scan_id)
    result = run_correlation(db, scan["_id"])
    return envelope(result)


@router.get("/scans/{scan_id}/correlations", summary="Correlation suggestions for a scan")
def list_correlations(
    scan_id: str,
    status: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    load_scan_for_user(db, user, scan_id)
    query: dict = {"scan_id": scan_id}
    if status:
        if status not in CORRELATION_STATUSES:
            raise bad_request("Unknown correlation status.", "invalid_filter")
        query["status"] = status
    total = db.correlations.count_documents(query)
    cursor = db.correlations.find(query).sort([("match_strength", 1), ("created_at", 1)]).skip((page - 1) * page_size).limit(page_size)
    return envelope([_public(d) for d in cursor], paginate_meta(page, page_size, total))


class CorrelationReview(BaseModel):
    status: str
    review_note: str = Field(default="", max_length=1000)


@router.patch("/correlations/{correlation_id}", summary="Accept, reject or defer a correlation")
def review_correlation(
    correlation_id: str,
    payload: CorrelationReview,
    user: dict = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict:
    if payload.status not in CORRELATION_STATUSES or payload.status == "suggested":
        raise bad_request("Status must be accepted, rejected or needs_review.", "invalid_status")
    doc = db.correlations.find_one({"_id": parse_object_id(correlation_id, "correlation id")})
    if not doc:
        raise not_found("Correlation not found.", "correlation_not_found")
    load_scan_for_user(db, user, doc["scan_id"])
    now = datetime.now(timezone.utc)
    db.correlations.update_one(
        {"_id": doc["_id"]},
        {"$set": {"status": payload.status, "review_note": redact(payload.review_note),
                  "reviewed_by": user["id"], "reviewed_at": now, "updated_at": now}},
    )
    return envelope(_public(db.correlations.find_one({"_id": doc["_id"]})))
