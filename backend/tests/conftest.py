import io
import zipfile

import mongomock
import pytest
from bson import ObjectId
from gridfs.errors import NoFile


class _FakeGridFSUpload:
    def __init__(self, collection, filename, metadata):
        self._id = ObjectId()
        self._collection = collection
        self._filename = filename
        self._metadata = metadata
        self._content = io.BytesIO()

    def write(self, content):
        self._content.write(content)

    def close(self):
        self._collection.insert_one({
            "_id": self._id,
            "filename": self._filename,
            "metadata": self._metadata,
            "content": self._content.getvalue(),
        })

    def abort(self):
        self._content.close()


class _FakeGridFSBucket:
    def __init__(self, db, bucket_name):
        self._files = db[f"_test_gridfs_{bucket_name}"]

    def open_upload_stream(self, filename, metadata=None):
        return _FakeGridFSUpload(self._files, filename, metadata)

    def open_download_stream(self, file_id):
        file = self._files.find_one({"_id": file_id})
        if not file:
            raise NoFile("GridFS file not found.")
        return io.BytesIO(file["content"])

    def delete(self, file_id):
        result = self._files.delete_one({"_id": file_id})
        if not result.deleted_count:
            raise NoFile("GridFS file not found.")


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own storage, no external keys, and a fresh settings cache."""
    from app.core import config, security
    from app.services import gridfs_storage

    monkeypatch.setenv("MONGODB_URI", "mongodb://unused.example/")
    monkeypatch.setenv("MONGODB_DATABASE", "androidsec_test")
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-value-that-is-long-enough-for-hs256")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("GOMOBSEC_API_KEY", "")
    monkeypatch.setenv("GOMOBSEC_ENABLED", "true")
    monkeypatch.setenv("STORAGE_ROOT", str(tmp_path / "storage"))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "storage" / "uploads"))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "storage" / "evidence"))
    monkeypatch.setenv("REPORT_DIR", str(tmp_path / "storage" / "reports"))
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setattr(gridfs_storage, "GridFSBucket", _FakeGridFSBucket)
    config.get_settings.cache_clear()
    security.login_limiter.reset()
    security.signup_limiter.reset()
    security.ai_limiter.reset()
    security.scan_limiter.reset()
    yield
    config.get_settings.cache_clear()


@pytest.fixture
def mongo_db():
    client = mongomock.MongoClient()
    return client["androidsec_test"]


def make_apk_bytes(entries: dict[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    contents = {"AndroidManifest.xml": b"<manifest/>", "classes.dex": b"dex\n035\0"}
    if entries is not None:
        contents = entries
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in contents.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.fixture
def apk_bytes():
    return make_apk_bytes()
