import hashlib
import io
import os
from pathlib import Path

import pytest

from app.core.errors import AppError
from app.services.gridfs_storage import delete_file, download_to_tempfile, file_exists, stream_in


def test_gridfs_file_round_trip_and_delete(mongo_db, tmp_path):
    content = b"gridfs file content"
    file_id, digest, size = stream_in(
        mongo_db, io.BytesIO(content), 100, kind="evidence", original_name="../capture.txt",
    )

    assert size == len(content)
    assert digest == hashlib.sha256(content).hexdigest()
    assert file_exists(mongo_db, file_id, "evidence")

    path = download_to_tempfile(mongo_db, file_id, "evidence", tmp_path)
    try:
        assert Path(path).read_bytes() == content
    finally:
        os.unlink(path)

    assert delete_file(mongo_db, file_id, "evidence")
    assert not file_exists(mongo_db, file_id, "evidence")
    assert not delete_file(mongo_db, file_id, "evidence")


def test_gridfs_upload_enforces_limit_without_saving_partial_file(mongo_db):
    with pytest.raises(AppError) as info:
        stream_in(mongo_db, io.BytesIO(b"x" * 11), 10, kind="apks", original_name="app.apk")

    assert info.value.status_code == 413
    assert mongo_db["_test_gridfs_apks"].count_documents({}) == 0
