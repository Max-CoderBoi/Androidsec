"""GridFS-backed storage for uploaded and generated files."""

import hashlib
import os
import secrets
import tempfile
from io import BytesIO
from pathlib import Path
from typing import BinaryIO

from bson import ObjectId
from bson.errors import InvalidId
from gridfs import GridFSBucket
from gridfs.errors import NoFile
from pymongo.database import Database

from app.core.errors import AppError

_CHUNK = 1024 * 1024
_BUCKETS = {"apks", "evidence", "reports", "provider_reports"}
_TEMP_SUFFIXES = {"apks": ".apk", "evidence": ".tmp", "reports": ".pdf", "provider_reports": ".json"}


def _bucket(db: Database, kind: str) -> GridFSBucket:
    if kind not in _BUCKETS:
        raise ValueError(f"Unknown GridFS file kind: {kind}")
    return GridFSBucket(db, bucket_name=kind)


def _object_id(file_id: str) -> ObjectId:
    try:
        return ObjectId(file_id)
    except (InvalidId, TypeError):
        raise FileNotFoundError("GridFS file is no longer available.") from None


def stream_in(
    db: Database,
    source: BinaryIO,
    max_bytes: int | None,
    *,
    kind: str,
    original_name: str,
) -> tuple[str, str, int]:
    """Stream a file into GridFS while enforcing its limit and computing its digest."""
    digest = hashlib.sha256()
    size = 0
    upload = _bucket(db, kind).open_upload_stream(
        f"{secrets.token_hex(24)}",
        metadata={"original_name": original_name},
    )
    try:
        while True:
            chunk = source.read(_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if max_bytes is not None and size > max_bytes:
                raise AppError(413, "file_too_large", "The file exceeds the configured size limit.")
            digest.update(chunk)
            upload.write(chunk)
        upload.close()
    except BaseException:
        upload.abort()
        raise
    return str(upload._id), digest.hexdigest(), size


def save_bytes(
    db: Database,
    content: bytes,
    max_bytes: int | None,
    *,
    kind: str,
    original_name: str,
) -> tuple[str, str, int]:
    return stream_in(db, BytesIO(content), max_bytes, kind=kind, original_name=original_name)


def open_download_stream(db: Database, file_id: str, kind: str):
    """Open an existing GridFS file, raising FileNotFoundError when it is absent."""
    try:
        return _bucket(db, kind).open_download_stream(_object_id(file_id))
    except NoFile:
        raise FileNotFoundError("GridFS file is no longer available.") from None


def download_to_tempfile(db: Database, file_id: str, kind: str, temp_dir: Path | None = None) -> str:
    """Copy a GridFS file to a temporary path for libraries that require one."""
    if temp_dir is not None:
        temp_dir.mkdir(parents=True, exist_ok=True)
    descriptor, path = tempfile.mkstemp(suffix=_TEMP_SUFFIXES.get(kind, ".tmp"), dir=temp_dir)
    stream = None
    try:
        stream = open_download_stream(db, file_id, kind)
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            while True:
                chunk = stream.read(_CHUNK)
                if not chunk:
                    break
                output.write(chunk)
        return path
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        os.unlink(path)
        raise
    finally:
        if stream is not None:
            stream.close()


def file_exists(db: Database, file_id: str, kind: str) -> bool:
    try:
        stream = open_download_stream(db, file_id, kind)
    except FileNotFoundError:
        return False
    stream.close()
    return True


def delete_file(db: Database, file_id: str | None, kind: str) -> bool:
    if not file_id:
        return False
    try:
        _bucket(db, kind).delete(_object_id(file_id))
    except (FileNotFoundError, NoFile):
        return False
    return True
