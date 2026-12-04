"""AndroidSec FastAPI application entry point."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.v1.routes import auth, correlations, evidence, findings, reports, scans
from app.core.config import get_settings
from app.core.errors import AppError
from app.db.mongo import ensure_indexes, get_db

logger = logging.getLogger("androidsec")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    logging.basicConfig(level=settings.log_level.upper())
    for warning in settings.validate_runtime():
        logger.warning(warning)
    settings.storage_root.mkdir(parents=True, exist_ok=True)
    for directory in (settings.upload_dir, settings.evidence_dir, settings.report_dir):
        directory.mkdir(parents=True, exist_ok=True)
    try:
        ensure_indexes(get_db())
    except Exception:  # noqa: BLE001 - API still starts so the dashboard can explain the problem
        logger.error("MongoDB is not reachable at startup; check MONGODB_URI in .env.")
    yield


app = FastAPI(
    title="AndroidSec API",
    version="0.1.0",
    description="Static Android APK security assessment with scan reporting and advisory AI remediation.",
    lifespan=lifespan,
    openapi_tags=[
        {"name": "auth", "description": "Sign-in and session"},
        {"name": "scans", "description": "APK upload and static scans"},
        {"name": "findings", "description": "Normalised findings, review and AI remediation"},
        {"name": "evidence", "description": "Evidence records associated with findings"},
        {"name": "correlations", "description": "Finding correlation records"},
        {"name": "reports", "description": "PDF reports"},
        {"name": "dashboard", "description": "Aggregate statistics"},
        {"name": "system", "description": "Configuration status"},
    ],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[get_settings().frontend_origin],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

PREFIX = "/api/v1"
for module in (auth, scans, findings, evidence, correlations, reports):
    app.include_router(module.router, prefix=PREFIX)


@app.get("/health", tags=["system"], summary="Liveness probe")
def health() -> dict:
    return {"data": {"status": "ok"}, "meta": {}}


def _error_body(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


@app.exception_handler(AppError)
async def app_error_handler(_: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content=_error_body(exc.code, exc.message),
                        headers=exc.headers)


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = {401: "unauthorised", 403: "forbidden", 404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
    return JSONResponse(status_code=exc.status_code, content=_error_body(code, str(exc.detail)[:300]))


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0] if exc.errors() else {}
    location = ".".join(str(part) for part in first.get("loc", []) if part not in ("body", "query", "path"))
    message = f"Invalid value for '{location}'." if location else "The request is invalid."
    return JSONResponse(status_code=422, content=_error_body("validation_error", message))


@app.exception_handler(Exception)
async def unhandled_error_handler(_: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled error")
    return JSONResponse(status_code=500, content=_error_body("internal", "An unexpected error occurred."))
