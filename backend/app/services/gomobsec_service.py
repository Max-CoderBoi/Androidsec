"""GoMobSec public API client.

The API key is sent only in the X-API-Key header. TLS verification remains enabled.
"""

import html
import re
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from app.core.config import get_settings
from app.core.redaction import redact
from app.core.security import RateLimiter


class GoMobSecError(Exception):
    def __init__(self, code: str, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.code, self.message = code, message
        self.retry_after = retry_after


_provider_request_limiter = RateLimiter(max_events=60, window_seconds=3600)


class GoMobSecClient:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        settings = get_settings()
        if not settings.gomobsec_enabled:
            raise GoMobSecError("provider_disabled", "GoMobSec integration is disabled in backend configuration.")
        key = api_key if api_key is not None else settings.gomobsec_api_key
        url = str(base_url if base_url is not None else settings.gomobsec_base_url).strip().rstrip("/")
        if not key or not key.strip():
            raise GoMobSecError("not_configured", "GOMOBSEC_API_KEY is not configured in the backend .env file.")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise GoMobSecError("invalid_url", "GOMOBSEC_BASE_URL must be an HTTPS base URL without credentials, query, or fragment.")

        self._api_key = key.strip()
        self._base_url = url
        self._uses_mock_transport = transport is not None
        self._rate_limit_wait_seconds = 0.0
        self._client = httpx.Client(
            base_url=url,
            headers={"X-API-Key": self._api_key},
            timeout=httpx.Timeout(timeout or settings.gomobsec_timeout),
            verify=True,
            transport=transport,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GoMobSecClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _response_detail(self, response: httpx.Response) -> str:
        detail = ""
        try:
            body = response.json()
            if isinstance(body, dict):
                for field in ("detail", "message", "error", "reason"):
                    value = body.get(field)
                    if value:
                        detail = str(value)
                        break
        except ValueError:
            pass

        if not detail:
            detail = response.text or response.reason_phrase
        if "html" in response.headers.get("content-type", "").lower() or "<html" in detail.lower():
            detail = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", detail)
            detail = html.unescape(re.sub(r"<[^>]+>", " ", detail))
        detail = detail.replace(self._api_key, "[redacted]")
        return redact(re.sub(r"\s+", " ", detail).strip())[:500]

    @staticmethod
    def _unwrap(payload: Any) -> Any:
        if isinstance(payload, dict) and isinstance(payload.get("data"), (dict, list)):
            return payload["data"]
        return payload

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        method = method.upper()
        retryable = method == "GET"
        attempts = 3 if retryable else 1
        response: httpx.Response | None = None
        for attempt in range(attempts):
            self._wait_for_provider_slot()
            try:
                response = self._client.request(method, path, **kwargs)
            except httpx.TimeoutException:
                if retryable and attempt + 1 < attempts:
                    time.sleep(0.25 * (attempt + 1))
                    continue
                raise GoMobSecError("timeout", "The GoMobSec API request timed out.") from None
            except httpx.TransportError as exc:
                if retryable and attempt + 1 < attempts:
                    time.sleep(0.25 * (attempt + 1))
                    continue
                raise GoMobSecError(
                    "unavailable",
                    f"Cannot connect securely to GoMobSec at {self._base_url} ({type(exc).__name__}).",
                ) from None

            if response.status_code in (502, 503, 504) and retryable and attempt + 1 < attempts:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = min(max(float(retry_after), 0.0), 2.0) if retry_after else 0.25 * (attempt + 1)
                except ValueError:
                    delay = 0.25 * (attempt + 1)
                time.sleep(delay)
                continue
            break

        if response is None:
            raise GoMobSecError("unavailable", "The GoMobSec API request did not return a response.")
        if response.status_code >= 400:
            detail = self._response_detail(response)
            context = f"GoMobSec returned HTTP {response.status_code} for {method} {path}"
            if response.status_code == 401:
                code, summary = "invalid_key", "Check GOMOBSEC_API_KEY and confirm API access is enabled for the account."
            elif response.status_code == 403:
                code, summary = "access_denied", "The account or plan does not permit this API operation."
            elif response.status_code == 429:
                code, summary = "rate_limited", "GoMobSec rate-limited the request. Retry after the provider's limit resets."
            elif response.status_code == 413:
                code, summary = "file_too_large", "GoMobSec rejected the APK because it exceeds the provider's upload limit."
            elif response.status_code >= 500:
                code, summary = "provider_unavailable", "GoMobSec is temporarily unavailable."
            else:
                code, summary = "api_error", "The GoMobSec API rejected the request."
            message = f"{context}; {summary}"
            if response.status_code == 429 and response.headers.get("Retry-After"):
                message += f" Retry-After: {response.headers['Retry-After']}."
            if detail:
                message += f" Detail: {detail}"
            retry_after = None
            if response.status_code == 429:
                try:
                    retry_after = float(response.headers["Retry-After"])
                except (KeyError, ValueError):
                    pass
            raise GoMobSecError(code, message, retry_after=retry_after)

        try:
            payload = response.json()
        except ValueError:
            raise GoMobSecError("invalid_response", "GoMobSec returned malformed JSON.") from None
        return self._unwrap(payload)

    def _wait_for_provider_slot(self) -> None:
        if self._uses_mock_transport:
            return
        while True:
            delay = _provider_request_limiter.check("gomobsec")
            if delay is None:
                return
            wait_seconds = delay + 0.05
            self._rate_limit_wait_seconds += wait_seconds
            time.sleep(wait_seconds)

    def _get_with_rate_limit_wait(
        self,
        path: str,
        *,
        on_rate_limit: Callable[[float], None] | None = None,
        **kwargs: Any,
    ) -> Any:
        retries = 0
        while True:
            try:
                return self._request("GET", path, **kwargs)
            except GoMobSecError as exc:
                if exc.code != "rate_limited" or self._uses_mock_transport or retries >= 3:
                    raise
                delay = max(exc.retry_after or 60.0, 1.0)
                self._rate_limit_wait_seconds += delay
                if on_rate_limit:
                    on_rate_limit(delay)
                time.sleep(delay)
                retries += 1

    def submit_scan(self, apk_path: Path, original_name: str, scan_mode: str) -> dict:
        if scan_mode not in ("quick", "static", "dynamic", "full"):
            raise GoMobSecError("invalid_scan_mode", "Unsupported GoMobSec scan mode.")
        with apk_path.open("rb") as handle:
            payload = self._request(
                "POST",
                "/api/v1/scans",
                data={"scan_mode": scan_mode, "project_name": Path(original_name).stem},
                files={"file": (original_name, handle, "application/vnd.android.package-archive")},
            )
        if not isinstance(payload, dict):
            raise GoMobSecError("invalid_response", "GoMobSec returned an unexpected scan submission response.")
        scan_id = payload.get("scan_id")
        if not isinstance(scan_id, str) or not scan_id.strip():
            raise GoMobSecError("invalid_response", "GoMobSec scan submission response did not include scan_id.")
        return payload

    def get_scan_status(
        self,
        scan_id: str,
        on_rate_limit: Callable[[float], None] | None = None,
    ) -> dict:
        payload = self._get_with_rate_limit_wait(
            f"/api/v1/scans/{quote(scan_id, safe='')}",
            on_rate_limit=on_rate_limit,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
            raise GoMobSecError("invalid_response", "GoMobSec returned an invalid scan status response.")
        return payload

    def wait_for_completion(
        self,
        scan_id: str,
        timeout_seconds: float = 1800,
        poll_interval_seconds: float = 60,
        on_status: Callable[[dict], None] | None = None,
    ) -> dict:
        deadline = time.monotonic() + timeout_seconds
        last_progress: int | None = None

        def notify_rate_limit(delay: float) -> None:
            if on_status:
                on_status({
                    "status": "rate_limited",
                    "progress": last_progress,
                    "retry_after": delay,
                })

        while True:
            status = self.get_scan_status(scan_id, on_rate_limit=notify_rate_limit)
            if on_status:
                on_status(status)
            progress = status.get("progress")
            if isinstance(progress, int):
                last_progress = progress
            state = status["status"].strip().lower()
            if state in ("completed", "complete", "done", "success", "succeeded"):
                return status
            if state in ("failed", "error", "cancelled", "canceled"):
                detail = status.get("error_message") or f"Provider scan ended with status '{state}'."
                raise GoMobSecError("scan_failed", redact(str(detail))[:500])
            remaining = deadline + self._rate_limit_wait_seconds - time.monotonic()
            if remaining <= 0:
                raise GoMobSecError("scan_timeout", "GoMobSec scan did not complete before the 30-minute timeout.")
            time.sleep(min(poll_interval_seconds, remaining))

    def get_findings(
        self,
        scan_id: str,
        on_rate_limit: Callable[[float], None] | None = None,
    ) -> dict:
        payload = self._get_with_rate_limit_wait(
            f"/api/v1/scans/{quote(scan_id, safe='')}/findings",
            on_rate_limit=on_rate_limit,
            params={"limit": 5000},
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
            raise GoMobSecError("invalid_response", "GoMobSec returned an invalid findings response.")
        total = payload.get("total")
        if not isinstance(total, int) or total < len(payload["findings"]):
            raise GoMobSecError("invalid_response", "GoMobSec returned an inconsistent findings count.")
        if total > len(payload["findings"]):
            raise GoMobSecError(
                "incomplete_report",
                f"GoMobSec returned {len(payload['findings'])} of {total} findings; the report is incomplete.",
            )
        return payload

    def get_report(
        self,
        scan_id: str,
        on_rate_limit: Callable[[float], None] | None = None,
    ) -> dict | list:
        payload = self._get_with_rate_limit_wait(
            f"/api/v1/scans/{quote(scan_id, safe='')}/report",
            on_rate_limit=on_rate_limit,
            params={"format": "json"},
        )
        if not isinstance(payload, (dict, list)):
            raise GoMobSecError("invalid_response", "GoMobSec returned an invalid JSON report.")
        return payload

    def list_scans(self, limit: int = 10) -> dict:
        payload = self._request("GET", "/api/v1/scans", params={"limit": limit})
        if not isinstance(payload, dict) or not isinstance(payload.get("scans"), list):
            raise GoMobSecError("invalid_response", "GoMobSec returned an invalid scan history response.")
        return payload

    def is_reachable(self) -> bool:
        self._request("GET", "/api/v1/health")
        return True
