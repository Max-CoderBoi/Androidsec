import io
import zipfile

import pytest

from app.core.errors import AppError
from app.services.storage import (random_storage_name, safe_original_name, sha256_file, stream_to_file,
                                  validate_apk)
from tests.conftest import make_apk_bytes


def test_original_name_drops_paths_and_control_characters():
    assert safe_original_name("../../etc/passwd.apk") == "passwd.apk"
    assert safe_original_name("C:\\temp\\app\x00.apk") == "app.apk"
    assert safe_original_name("") == "upload"


def test_random_storage_names_are_unique_and_keep_extension():
    a, b = random_storage_name(".apk"), random_storage_name(".apk")
    assert a != b and a.endswith(".apk") and len(a) > 40


def test_stream_to_file_computes_sha256_and_enforces_limit(tmp_path):
    data = b"hello world"
    dest = tmp_path / "x.apk"
    digest, size = stream_to_file(io.BytesIO(data), dest, max_bytes=100)
    assert size == len(data)
    assert digest == sha256_file(dest)
    assert digest == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"


def test_stream_to_file_rejects_oversized_upload(tmp_path):
    dest = tmp_path / "big.apk"
    with pytest.raises(AppError) as info:
        stream_to_file(io.BytesIO(b"x" * 50), dest, max_bytes=10)
    assert info.value.status_code == 413
    assert not dest.exists()


def test_validate_apk_accepts_valid_archive(tmp_path):
    path = tmp_path / "ok.apk"
    path.write_bytes(make_apk_bytes())
    validate_apk(path)


def test_validate_apk_rejects_non_zip_even_with_apk_name(tmp_path):
    path = tmp_path / "fake.apk"
    path.write_bytes(b"MZ this is an exe")
    with pytest.raises(AppError) as info:
        validate_apk(path)
    assert info.value.code == "invalid_apk"


def test_validate_apk_requires_manifest(tmp_path):
    path = tmp_path / "nomanifest.apk"
    path.write_bytes(make_apk_bytes({"classes.dex": b"dex"}))
    with pytest.raises(AppError):
        validate_apk(path)


def test_validate_apk_rejects_zip_slip_member(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
        archive.writestr("../evil.sh", b"echo")
    path = tmp_path / "slip.apk"
    path.write_bytes(buffer.getvalue())
    with pytest.raises(AppError):
        validate_apk(path)
