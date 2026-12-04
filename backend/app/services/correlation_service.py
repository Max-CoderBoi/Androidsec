"""Deterministic, rule-based static/dynamic correlation (research contribution A).

No LLM is involved. Matching is driven by explicit rules: a static finding signal, a dynamic
evidence observation, and a shared key (host/endpoint or component/file). Pairs with no shared
key are never suggested. Output is a *suggestion*; analysts accept or reject it.

Matching logic is kept pure (no database access) so it can be unit tested directly.
"""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from pymongo.database import Database

from app.core.constants import CORRELATION_RULESET_VERSION
from app.core.redaction import redact
from app.db.mongo import serialize

DUPLICATE_RULE = "DUP-001"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    finding_signal: str          # key into FINDING_SIGNALS
    evidence_observation: str    # value of evidence.observed_behavior
    key_kind: str                # "endpoint" (strong) or "component" (moderate)


RULES: tuple[Rule, ...] = (
    Rule("COR-001", "Cleartext traffic observed for a flagged endpoint", "cleartext",
         "cleartext_traffic", "endpoint"),
    Rule("COR-002", "Exported component reachable without expected authorization", "exported",
         "unauthorized_component_access", "component"),
    Rule("COR-003", "Sensitive storage indicator with exposed value", "sensitive_storage",
         "sensitive_value_exposed", "component"),
    Rule("COR-004", "Authentication weakness observed on the same endpoint or component", "auth",
         "auth_bypass_or_weakness", "endpoint"),
)

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}

# Plain-text keyword signals derived from the normalized finding title/category.
FINDING_SIGNALS: dict[str, tuple[str, ...]] = {
    "cleartext": ("cleartext", "clear text", "http traffic", "usesCleartextTraffic"),
    "exported": ("exported", "export"),
    "sensitive_storage": ("sensitive", "shared preference", "world readable", "world-readable",
                          "external storage", "sqlite", "plaintext storage"),
    "auth": ("authentication", "auth", "hardcoded credential", "hardcoded password", "password"),
}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _endpoint_key(value: Any) -> str:
    text = _norm(value)
    for prefix in ("https://", "http://"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text.split("/")[0].split(":")[0].rstrip("/")


def finding_signals(finding: dict) -> set[str]:
    scanner_ref = finding.get("provider_ref") or finding.get("mobsf_ref") or {}
    section = _norm(scanner_ref.get("section"))
    haystack = " ".join([_norm(finding.get("title")), _norm(finding.get("category"))])
    if section == "network_security":
        haystack += " cleartext"
    return {signal for signal, words in FINDING_SIGNALS.items()
            if any(word.lower() in haystack for word in words)}


def _shared_key(rule: Rule, finding: dict, evidence: dict) -> tuple[str, str] | None:
    """Return (key_name, value) if finding and evidence share a reliable key for this rule."""
    if rule.key_kind == "endpoint":
        f_host = _endpoint_key(finding.get("endpoint"))
        e_host = _endpoint_key(evidence.get("endpoint") or evidence.get("host"))
        if f_host and e_host and f_host == e_host:
            return ("endpoint", f_host)
        return None
    f_comp = _norm(finding.get("component"))
    e_comp = _norm(evidence.get("component"))
    if f_comp and e_comp and f_comp == e_comp:
        return ("component", f_comp)
    f_file = _norm(finding.get("file_path"))
    e_file = _norm(evidence.get("app_file_path"))
    if f_file and e_file and f_file == e_file:
        return ("file_path", f_file)
    return None


@dataclass
class Candidate:
    rule_id: str
    rule_title: str
    kind: str
    source_finding_ids: list[str]
    evidence_ids: list[str]
    match_strength: str
    match_reason: str
    key: dict = field(default_factory=dict)

    def identity(self) -> str:
        raw = "|".join([self.rule_id, ",".join(sorted(self.source_finding_ids)),
                        ",".join(sorted(self.evidence_ids))])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def find_candidates(findings: list[dict], evidence: list[dict]) -> list[Candidate]:
    """Pure matching function. Inputs are dicts carrying string 'id' keys."""
    candidates: dict[str, Candidate] = {}

    # Duplicates: identical fingerprint within the same scan.
    by_fingerprint: dict[str, list[dict]] = {}
    for finding in findings:
        by_fingerprint.setdefault(finding["fingerprint"], []).append(finding)
    for group in by_fingerprint.values():
        if len(group) < 2:
            continue
        ids = [str(f["id"]) for f in group]
        candidate = Candidate(
            rule_id=DUPLICATE_RULE,
            rule_title="Likely duplicate finding (same fingerprint in this scan)",
            kind="duplicate",
            source_finding_ids=ids,
            evidence_ids=[],
            match_strength="strong",
            match_reason=f"{len(group)} findings share the same title, category and location fingerprint.",
            key={"fingerprint": group[0]["fingerprint"]},
        )
        candidates[candidate.identity()] = candidate

    # Static/dynamic pairs governed by explicit rules.
    for rule in RULES:
        for finding in findings:
            if rule.finding_signal not in finding_signals(finding):
                continue
            for item in evidence:
                if item.get("observed_behavior") != rule.evidence_observation:
                    continue
                shared = _shared_key(rule, finding, item)
                if not shared:
                    continue
                key_name, key_value = shared
                strength = "strong" if key_name == "endpoint" else "moderate"
                reason = (
                    f"Both reference the same {key_name} '{redact(key_value)}': static finding "
                    f"'{redact(finding.get('title', ''))[:120]}' and dynamic evidence "
                    f"'{redact(item.get('title', ''))[:120]}' (observed: {rule.evidence_observation})."
                )
                candidate = Candidate(
                    rule_id=rule.rule_id,
                    rule_title=rule.title,
                    kind="static_dynamic",
                    source_finding_ids=[str(finding["id"])],
                    evidence_ids=[str(item["id"])],
                    match_strength=strength,
                    match_reason=reason,
                    key={key_name: key_value},
                )
                candidates[candidate.identity()] = candidate

    return list(candidates.values())


def run_correlation(db: Database, scan_id: Any) -> dict:
    """Recompute correlations for a scan. Preserves analyst decisions on re-run."""
    from bson import ObjectId

    scan_oid = scan_id if isinstance(scan_id, ObjectId) else ObjectId(str(scan_id))
    findings = [serialize(doc) for doc in db.findings.find({"scan_id": str(scan_oid)})]
    evidence = [serialize(doc) for doc in db.evidence.find({"scan_id": str(scan_oid)})]
    candidates = find_candidates(findings, evidence)
    now = datetime.now(timezone.utc)
    produced_ids: set[str] = set()

    for candidate in candidates:
        produced_ids.add(candidate.identity())
        existing = db.correlations.find_one({"scan_id": str(scan_oid), "identity": candidate.identity()})
        if existing:
            db.correlations.update_one({"_id": existing["_id"]}, {"$set": {"updated_at": now, "stale": False}})
            continue
        db.correlations.insert_one({
            "scan_id": str(scan_oid),
            "identity": candidate.identity(),
            "rule_id": candidate.rule_id,
            "rule_version": CORRELATION_RULESET_VERSION,
            "rule_title": candidate.rule_title,
            "kind": candidate.kind,
            "source_finding_ids": candidate.source_finding_ids,
            "evidence_ids": candidate.evidence_ids,
            "match_strength": candidate.match_strength,
            "match_reason": candidate.match_reason,
            "key": candidate.key,
            "status": "suggested",
            "review_note": "",
            "reviewed_by": None,
            "reviewed_at": None,
            "stale": False,
            "created_at": now,
            "updated_at": now,
        })

    # Suggestions no longer supported by the data are removed; analyst decisions are kept but flagged.
    db.correlations.delete_many({"scan_id": str(scan_oid), "status": "suggested",
                                 "identity": {"$nin": list(produced_ids)}})
    db.correlations.update_many({"scan_id": str(scan_oid), "status": {"$ne": "suggested"},
                                 "identity": {"$nin": list(produced_ids)}}, {"$set": {"stale": True}})

    return {"generated": len(candidates), "rule_version": CORRELATION_RULESET_VERSION}
