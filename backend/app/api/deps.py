"""Shared FastAPI dependencies: authentication, scan visibility and response helpers."""

from typing import Any

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from pymongo.database import Database

from app.core.errors import AppError, not_found
from app.core.security import decode_access_token
from app.db.mongo import get_db, parse_object_id, serialize

_bearer = HTTPBearer(auto_error=False)


def envelope(data: Any, meta: dict | None = None) -> dict:
    return {"data": data, "meta": meta or {}}


def paginate_meta(page: int, page_size: int, total: int) -> dict:
    return {"page": page, "page_size": page_size, "total": total,
            "total_pages": max(1, -(-total // page_size))}


def public_user(user: dict) -> dict:
    return {k: v for k, v in user.items() if k not in {"password_hash", "role"}}


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    unauthorised = AppError(401, "unauthorised", "Sign in to continue.",
                            headers={"WWW-Authenticate": "Bearer"})
    # Credentials are checked before any database access, so anonymous requests always get 401.
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorised
    try:
        payload = decode_access_token(credentials.credentials)
    except InvalidTokenError:
        raise unauthorised from None
    db = get_db()
    user_doc = db.users.find_one({"_id": parse_object_id(str(payload.get("sub", "")), "user")})
    if not user_doc or user_doc.get("status") != "active":
        raise unauthorised
    return serialize(user_doc)


def load_scan_for_user(db: Database, user: dict, scan_id: str) -> dict:
    """Accounts can access their own scans only; foreign scans return 404 to avoid enumeration."""
    scan = db.scans.find_one({"_id": parse_object_id(scan_id, "scan id")})
    if not scan:
        raise not_found("Scan not found.", "scan_not_found")
    if scan.get("user_id") != user["id"]:
        raise not_found("Scan not found.", "scan_not_found")
    return scan


def load_finding_for_user(db: Database, user: dict, finding_id: str) -> tuple[dict, dict]:
    finding = db.findings.find_one({"_id": parse_object_id(finding_id, "finding id")})
    if not finding:
        raise not_found("Finding not found.", "finding_not_found")
    scan = load_scan_for_user(db, user, finding["scan_id"])
    return finding, scan

