"""MongoDB Atlas connection, collection accessors and index creation."""

from functools import lru_cache

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.database import Database

from app.core.config import get_settings
from app.core.errors import bad_request, unavailable


@lru_cache
def get_client() -> MongoClient:
    settings = get_settings()
    if not settings.mongo_configured:
        raise unavailable("MongoDB is not configured. Set MONGODB_URI in the root .env file and restart the API.",
                          code="database_not_configured")
    return MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=5000, tz_aware=True)


def get_db() -> Database:
    return get_client()[get_settings().mongodb_database]


def ensure_indexes(db: Database) -> None:
    db.users.create_index([("email", ASCENDING)], unique=True)
    db.scans.create_index([("sha256", ASCENDING)])
    db.scans.create_index([("status", ASCENDING), ("created_at", DESCENDING)])
    db.scans.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    db.findings.create_index([("scan_id", ASCENDING), ("severity", ASCENDING)])
    db.findings.create_index([("fingerprint", ASCENDING)])
    db.findings.create_index([("severity", ASCENDING)])
    db.evidence.create_index([("scan_id", ASCENDING), ("created_at", DESCENDING)])
    db.correlations.create_index([("scan_id", ASCENDING), ("rule_id", ASCENDING)])
    db.remediations.create_index([("finding_id", ASCENDING), ("created_at", DESCENDING)])
    db.reports.create_index([("scan_id", ASCENDING), ("created_at", DESCENDING)])


def parse_object_id(value: str, label: str = "id") -> ObjectId:
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        raise bad_request(f"Invalid {label}.", code="invalid_id") from None


def serialize(doc: dict | None) -> dict | None:
    """Convert a Mongo document to JSON-friendly data: _id -> id, ObjectId/datetime -> str."""
    if doc is None:
        return None
    out: dict = {}
    for key, value in doc.items():
        if key == "_id":
            out["id"] = str(value)
        elif isinstance(value, ObjectId):
            out[key] = str(value)
        elif hasattr(value, "isoformat"):
            out[key] = value.isoformat()
        else:
            out[key] = value
    return out
