"""Protected local file storage: random names, size limits, APK/evidence validation, safe deletion."""

import hashlib
import re
import secrets
import zipfile
from pathlib import Path
from typing import BinaryIO

from app.core.constants import ALLOWED_EVIDENCE_EXTENSIONS
from app.core.errors import AppError, unprocessable

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_ZIP_MAGIC = b"PK\x03\x04"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_CHUNK = 1024 * 1024


def safe_original_name(name: str | None, fallback: str = "upload") -> str:
    """Keep only the final path component, strip control characters, bound the length."""
    base = (name or "").replace("\\", "/").split("/")[-1]
    base = _CONTROL_CHARS.sub("", base).strip().strip(".")
    base = re.sub(r"[<>:\"|?*]", "_", base)
    return base[:200] or fallback


def random_storage_name(extension: str) -> str:
    return f"{secrets.token_hex(24)}{extension.lower()}"


def stream_to_file(source: BinaryIO, destination: Path, max_bytes: int) -> tuple[str, int]:
    """Copy a stream to disk while hashing it. Aborts (and removes the file) if it exceeds max_bytes."""
    digest = hashlib.sha256()
    size = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with destination.open("wb") as out:
            while True:
                chunk = source.read(_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise AppError(413, "file_too_large", "The file exceeds the configured size limit.")
                digest.update(chunk)
                out.write(chunk)
    except AppError:
        destination.unlink(missing_ok=True)
        raise
    return digest.hexdigest(), size


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_apk(path: Path) -> None:
    """Validate by content, not filename: ZIP signature, readable archive, AndroidManifest present."""
    with path.open("rb") as handle:
        if handle.read(4) != _ZIP_MAGIC:
            raise unprocessable("The file is not a valid APK (missing archive signature).", "invalid_apk")
    if not zipfile.is_zipfile(path):
        raise unprocessable("The file is not a readable APK archive.", "invalid_apk")
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if "AndroidManifest.xml" not in names:
            raise unprocessable("The archive does not contain AndroidManifest.xml.", "invalid_apk")
        for member in names:
            if member.startswith("/") or ".." in Path(member).parts:
                raise unprocessable("The archive contains unsafe paths.", "invalid_apk")


def validate_evidence_content(path: Path, extension: str) -> None:
    head = path.read_bytes()[:8]
    if extension == ".png" and not head.startswith(_PNG_MAGIC):
        raise unprocessable("The image content does not match a PNG file.", "invalid_evidence_file")
    if extension in (".jpg", ".jpeg") and not head.startswith(_JPEG_MAGIC):
        raise unprocessable("The image content does not match a JPEG file.", "invalid_evidence_file")


def check_evidence_extension(filename: str) -> str:
    extension = Path(filename).suffix.lower()
    if extension not in ALLOWED_EVIDENCE_EXTENSIONS:
        raise unprocessable(
            "Unsupported evidence file type. Allowed: " + ", ".join(sorted(ALLOWED_EVIDENCE_EXTENSIONS)) + ".",
            "invalid_evidence_file",
        )
    return extension


def delete_within(base: Path, path: Path) -> None:
    """Delete a file only if it resolves inside the given base directory."""
    resolved_base = base.resolve()
    resolved = path.resolve()
    if resolved_base not in resolved.parents:
        return
    resolved.unlink(missing_ok=True)
