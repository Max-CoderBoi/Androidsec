from bson import ObjectId

from app.services.correlation_service import DUPLICATE_RULE, find_candidates, run_correlation
from app.services.finding_normalizer import fingerprint


def _finding(fid, title, *, category="Network", endpoint=None, component=None, file_path=None,
             section="code_analysis", fp=None):
    return {"id": fid, "title": title, "category": category, "endpoint": endpoint, "component": component,
            "file_path": file_path, "provider_ref": {"section": section}, "severity": "High",
            "fingerprint": fp or fid}


def _evidence(eid, observed, *, endpoint=None, host=None, component=None, app_file_path=None):
    return {"id": eid, "title": f"evidence {eid}", "observed_behavior": observed, "endpoint": endpoint,
            "host": host, "component": component, "app_file_path": app_file_path}


def test_positive_match_cleartext_same_host():
    findings = [_finding("f1", "Cleartext traffic permitted", endpoint="api.example.com", section="network_security")]
    evidence = [_evidence("e1", "cleartext_traffic", host="API.example.com")]
    result = find_candidates(findings, evidence)
    assert len(result) == 1
    c = result[0]
    assert c.rule_id == "COR-001" and c.match_strength == "strong"
    assert c.source_finding_ids == ["f1"] and c.evidence_ids == ["e1"]
    assert "same endpoint" in c.match_reason


def test_negative_match_when_no_shared_key():
    findings = [_finding("f1", "Cleartext traffic permitted", endpoint="api.example.com", section="network_security")]
    evidence = [_evidence("e1", "cleartext_traffic", host="other.example.org")]
    assert find_candidates(findings, evidence) == []


def test_negative_match_when_observation_type_differs():
    findings = [_finding("f1", "Cleartext traffic permitted", endpoint="api.example.com", section="network_security")]
    evidence = [_evidence("e1", "auth_bypass_or_weakness", host="api.example.com")]
    assert find_candidates(findings, evidence) == []


def test_insufficient_evidence_without_any_common_key_is_not_correlated_even_if_both_high():
    findings = [_finding("f1", "Activity exported", component=None)]
    evidence = [_evidence("e1", "unauthorized_component_access", component=None)]
    assert find_candidates(findings, evidence) == []


def test_exported_component_matches_on_component_with_moderate_strength():
    findings = [_finding("f1", "Activity exported", component="com.example.AdminActivity", section="manifest_analysis")]
    evidence = [_evidence("e1", "unauthorized_component_access", component="com.example.adminactivity")]
    result = find_candidates(findings, evidence)
    assert [c.rule_id for c in result] == ["COR-002"]
    assert result[0].match_strength == "moderate"


def test_duplicate_findings_with_same_fingerprint_are_grouped():
    findings = [_finding("f1", "Weak hash", fp="same"), _finding("f2", "Weak hash", fp="same"),
                _finding("f3", "Other", fp="different")]
    result = find_candidates(findings, [])
    assert len(result) == 1
    assert result[0].rule_id == DUPLICATE_RULE
    assert sorted(result[0].source_finding_ids) == ["f1", "f2"]


def test_fingerprint_does_not_merge_distinct_components():
    a = fingerprint("s", "Manifest", "Activity exported", "com.a.One", None, None, "exported")
    b = fingerprint("s", "Manifest", "Activity exported", "com.a.Two", None, None, "exported")
    assert a != b


def test_run_correlation_persists_and_preserves_analyst_decision():
    import mongomock

    db = mongomock.MongoClient()["t"]
    scan_id = ObjectId()
    db.findings.insert_one({"scan_id": str(scan_id), "title": "Cleartext traffic permitted", "category": "Network",
                            "endpoint": "api.example.com", "component": None, "file_path": None,
                            "provider_ref": {"section": "network_security"}, "severity": "High",
                            "fingerprint": "fp1"})
    db.evidence.insert_one({"scan_id": str(scan_id), "title": "Burp capture", "observed_behavior": "cleartext_traffic",
                            "endpoint": "api.example.com", "host": None, "component": None,
                            "app_file_path": None})

    run_correlation(db, scan_id)
    first = db.correlations.find_one({"scan_id": str(scan_id)})
    assert first["status"] == "suggested"
    db.correlations.update_one({"_id": first["_id"]}, {"$set": {"status": "accepted", "review_note": "confirmed by analyst"}})

    run_correlation(db, scan_id)
    again = db.correlations.find_one({"scan_id": str(scan_id)})
    assert again["status"] == "accepted"
    assert again["review_note"] == "confirmed by analyst"
    assert db.correlations.count_documents({"scan_id": str(scan_id)}) == 1
    # Accepting a relationship must never change the underlying finding's verification status.
    assert "verification_status" not in db.findings.find_one({"scan_id": str(scan_id)})
