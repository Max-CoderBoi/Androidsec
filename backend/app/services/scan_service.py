"""GoMobSec scan submission, progress tracking, normalization and persistence."""

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bson import ObjectId
from pymongo.database import Database

from app.core.config import get_settings
from app.core.redaction import redact
from app.services.finding_normalizer import normalize_gomobsec_findings
from app.services.gomobsec_service import GoMobSecClient, GoMobSecError
from app.services.gridfs_storage import delete_file, download_to_tempfile, save_bytes
from app.services.storage import safe_original_name

logger = logging.getLogger("androidsec.scan")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def set_status(db: Database, scan_id: ObjectId, status: str, **extra) -> None:
    db.scans.update_one({"_id": scan_id}, {"$set": {"status": status, "updated_at": _now(), **extra}})


def _report_value(report: dict | list, status: dict, *keys: str) -> Any:
    sources = [report, status]
    if isinstance(report, dict) and isinstance(report.get("application"), dict):
        sources.insert(1, report["application"])
    nested_aliases = {
        "package_name": "package",
        "version_name": "version",
        "app_name": "name",
    }
    for source in sources:
        if isinstance(source, dict):
            for key in keys:
                value = source.get(key, source.get(nested_aliases.get(key, "")))
                if value is not None and value != "":
                    return value
    return None


def _provider_report_summary(report: dict | list) -> dict | None:
    if not isinstance(report, dict):
        return None

    def numeric_fields(source: Any, keys: tuple[str, ...]) -> dict[str, int | float]:
        if not isinstance(source, dict):
            return {}
        return {
            key: source[key]
            for key in keys
            if isinstance(source.get(key), (int, float)) and not isinstance(source[key], bool)
        }

    application = report.get("application")
    summary = numeric_fields(
        report.get("summary"),
        ("total", "critical", "high", "medium", "low", "info", "false_positives_suppressed", "accepted_risks"),
    )
    coverage = numeric_fields(
        report.get("control_coverage"),
        ("total_controls", "tested_controls", "not_tested_controls", "tested_percentage"),
    )
    network = report.get("network_coverage")
    network_summary: dict[str, Any] = numeric_fields(network, ("discovered", "assessed", "not_assessed"))
    if isinstance(network, dict):
        if isinstance(network.get("active_testing"), bool):
            network_summary["active_testing"] = network["active_testing"]
        for key in ("reason", "statement"):
            value = network.get(key)
            if isinstance(value, str) and value:
                network_summary[key] = redact(value)[:400]

    application_summary = {}
    if isinstance(application, dict):
        for key in ("package", "platform", "version"):
            value = application.get(key)
            if isinstance(value, str) and value:
                application_summary[key] = redact(value)[:160]

    return {
        "tool": redact(str(report.get("tool") or "GoMobSec"))[:80],
        "schema_version": redact(str(report.get("schema_version") or ""))[:40],
        "generated_at": redact(str(report.get("generated_at") or ""))[:80],
        "application": application_summary,
        "summary": summary,
        "network_coverage": network_summary,
        "control_coverage": coverage,
        "entry_points_count": len(report.get("entry_points", [])) if isinstance(report.get("entry_points"), list) else 0,
        "attack_chains_count": len(report.get("attack_chains", [])) if isinstance(report.get("attack_chains"), list) else 0,
    }


def _merge_provider_report_findings(findings: list[dict], report: dict | list) -> list[dict]:
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        return findings

    def identity(item: dict) -> tuple[str, set[str]]:
        title = " ".join(str(item.get("title") or "").lower().split())
        locations = {
            str(item[key]).strip().lower()
            for key in ("location", "file_path", "file", "path")
            if isinstance(item.get(key), str) and item[key].strip()
        }
        location = item.get("location")
        if isinstance(location, dict):
            locations.update(
                str(location[key]).strip().lower()
                for key in ("file_path", "file", "path")
                if isinstance(location.get(key), str) and location[key].strip()
            )
        return title, locations

    report_by_title: dict[str, list[dict]] = {}
    for item in report["findings"]:
        if isinstance(item, dict):
            title, _ = identity(item)
            if title:
                report_by_title.setdefault(title, []).append(item)

    context_fields = (
        "module", "finding_class", "status", "ai_analysis", "ai_reason", "ai_confidence",
        "ai_exploitability", "ai_false_positive_confidence", "ai_attack_chains", "agent_verified",
        "agent_validation_confidence", "agent_validation_issues", "agent_validation_status",
        "agent_validation_note", "agent_review_required", "agent_remediation",
        "agent_executive_summary", "agent_narrative", "cvss_version", "cvss_vector",
        "cvss_v31_vector", "owasp_top10", "standard",
    )
    fallback_fields = (
        "description", "remediation", "evidence", "location", "file", "cvss_score",
        "masvs_category", "cwe_id", "category", "severity",
    )
    merged = []
    for finding in findings:
        title, locations = identity(finding)
        candidates = report_by_title.get(title, [])
        matching = [candidate for candidate in candidates if locations.intersection(identity(candidate)[1])]
        source = matching[0] if len(matching) == 1 else candidates[0] if len(candidates) == 1 else None
        if source is None:
            merged.append(finding)
            continue
        item = dict(finding)
        for key in context_fields:
            value = source.get(key)
            if value not in (None, "", [], {}):
                item[key] = value
        for key in fallback_fields:
            if item.get(key) in (None, "", [], {}) and source.get(key) not in (None, "", [], {}):
                item[key] = source[key]
        merged.append(item)
    return merged


def run_provider_scan(db: Database, scan_id: str) -> None:
    """Run the selected GoMobSec mode and persist results; failures stay visible on the scan."""
    settings = get_settings()
    oid = ObjectId(scan_id)
    scan = db.scans.find_one({"_id": oid})
    if not scan:
        logger.warning("provider scan requested for unknown AndroidSec scan")
        return

    mode = scan.get("analysis_type") or "static"
    set_status(db, oid, "running", error_summary=None, error_code=None)
    try:
        if not settings.gomobsec_enabled:
            raise GoMobSecError("provider_disabled", "GOMOBSEC_ENABLED is false in the backend .env file.")
        if not settings.gomobsec_api_key:
            raise GoMobSecError("not_configured", "Set GOMOBSEC_API_KEY in the backend .env file.")

        with GoMobSecClient() as client:
            previous_provider_id = scan.get("provider_scan_id")
            previous_provider_status = str(scan.get("provider_status") or "").lower()
            provider_scan_is_active = previous_provider_id and previous_provider_status not in (
                "completed", "complete", "done", "success", "succeeded",
                "failed", "error", "cancelled", "canceled",
            )
            if provider_scan_is_active:
                provider_scan_id = previous_provider_id
                logger.info("resuming existing GoMobSec scan id=%s", provider_scan_id)
            else:
                try:
                    apk_path = download_to_tempfile(db, scan["storage_path"], "apks", settings.upload_dir)
                except FileNotFoundError:
                    raise GoMobSecError("file_missing", "The stored APK is no longer available.") from None
                try:
                    submitted = client.submit_scan(
                        Path(apk_path), safe_original_name(scan["original_filename"]), mode,
                    )
                finally:
                    Path(apk_path).unlink(missing_ok=True)
                provider_scan_id = submitted["scan_id"]
                set_status(
                    db,
                    oid,
                    "running",
                    provider="gomobsec",
                    provider_scan_id=provider_scan_id,
                    analysis_type=mode,
                    provider_status=submitted.get("status"),
                    provider_progress=0,
                    provider_retry_at=None,
                )

            def persist_progress(provider_status: dict) -> None:
                update: dict[str, Any] = {
                    "provider_status": provider_status.get("status"),
                    "provider_retry_at": None,
                }
                progress = provider_status.get("progress")
                if isinstance(progress, int):
                    update["provider_progress"] = progress
                if provider_status.get("status") == "rate_limited":
                    delay = max(float(provider_status.get("retry_after") or 60), 1)
                    update["provider_retry_at"] = _now() + timedelta(seconds=delay)
                set_status(
                    db,
                    oid,
                    "running",
                    **update,
                )

            completed_status = client.wait_for_completion(provider_scan_id, on_status=persist_progress)

            def notify_provider_rate_limit(delay: float) -> None:
                persist_progress({
                    "status": "rate_limited",
                    "progress": completed_status.get("progress", 100),
                    "retry_after": delay,
                })

            findings_payload = client.get_findings(
                provider_scan_id,
                on_rate_limit=notify_provider_rate_limit,
            )
            persist_progress(completed_status)
            provider_report = client.get_report(
                provider_scan_id,
                on_rate_limit=notify_provider_rate_limit,
            )
            persist_progress(completed_status)

        provider_findings = _merge_provider_report_findings(
            findings_payload["findings"],
            provider_report,
        )
        raw_result = {
            "scan": completed_status,
            "findings": findings_payload,
            "report": provider_report,
        }
        raw_result_bytes = json.dumps(raw_result, ensure_ascii=False).encode("utf-8")
        delete_file(db, scan.get("provider_report_path"), "provider_reports")
        report_id, _, _ = save_bytes(
            db,
            raw_result_bytes,
            len(raw_result_bytes),
            kind="provider_reports",
            original_name=f"{scan_id}.json",
        )
        set_status(
            db,
            oid,
            "running",
            provider_report_path=report_id,
            raw_report_metadata={
                "provider": "gomobsec",
                "provider_scan_id": provider_scan_id,
                "report_path": report_id,
            },
        )

        findings = normalize_gomobsec_findings(scan_id, provider_findings)
        if len(findings) != len(provider_findings):
            raise GoMobSecError(
                "incomplete_report",
                f"AndroidSec could not normalize {len(provider_findings) - len(findings)} provider finding(s); results were not marked complete.",
            )

        db.findings.delete_many({"scan_id": scan_id})
        now = _now()
        for finding in findings:
            finding["created_at"] = now
            finding["updated_at"] = now
        if findings:
            db.findings.insert_many(findings)

        severity_counts: dict[str, int] = {}
        for finding in findings:
            severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1
        set_status(
            db,
            oid,
            "completed",
            provider="gomobsec",
            provider_scan_id=provider_scan_id,
            analysis_type=mode,
            provider_status=completed_status.get("status"),
            provider_progress=completed_status.get("progress", 100),
            provider_retry_at=None,
            provider_report_path=report_id,
            package_name=_report_value(provider_report, completed_status, "package_name"),
            version_name=_report_value(provider_report, completed_status, "version_name"),
            app_name=_report_value(provider_report, completed_status, "app_name"),
            security_score=_report_value(provider_report, completed_status, "security_score", "score"),
            provider_report_summary=_provider_report_summary(provider_report),
            raw_report_metadata={
                "provider": "gomobsec",
                "provider_scan_id": provider_scan_id,
                "report_path": report_id,
            },
            summary={
                "finding_count": len(findings),
                "severity_counts": severity_counts,
                "tool_versions": {"GoMobSec": "API v1"},
            },
            completed_at=now,
        )
        logger.info("GoMobSec scan completed mode=%s findings=%d", mode, len(findings))
    except GoMobSecError as exc:
        message = redact(exc.message)[:500]
        logger.warning("GoMobSec scan failed code=%s message=%s", exc.code, message)
        set_status(db, oid, "failed", error_code=exc.code, error_summary=message)
    except Exception:  # noqa: BLE001 - keep the API alive; details are logged, not returned
        logger.exception("unexpected GoMobSec scan failure")
        set_status(
            db,
            oid,
            "failed",
            error_code="internal",
            error_summary="An unexpected error occurred during the GoMobSec scan. Retry or check the API logs.",
        )
