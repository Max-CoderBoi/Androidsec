"""PDF report generation with ReportLab. All free text is redacted before rendering."""

from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.constants import SEVERITIES
from app.core.redaction import redact, truncate

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#7f1d1d"),
    "High": colors.HexColor("#b91c1c"),
    "Medium": colors.HexColor("#b45309"),
    "Low": colors.HexColor("#1d4ed8"),
    "Informational": colors.HexColor("#475569"),
}


def _p(text: str, style) -> Paragraph:
    from xml.sax.saxutils import escape

    return Paragraph(escape(redact(text or "")).replace("\n", "<br/>"), style)


def _table(rows: list[list], widths: list[float]) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    return table


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(18 * mm, 10 * mm, "AndroidSec security assessment report — confidential")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_report(path: Path, scan: dict, findings: list[dict], evidence: list[dict],
                 correlations: list[dict], remediations: dict[str, dict], tool_versions: dict[str, str]) -> Path:
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = styles["Normal"].clone("small", fontSize=8, leading=10)
    heading = styles["Heading2"]
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    story: list = [
        Paragraph("AndroidSec Assessment Report", styles["Title"]),
        _p(f"Generated: {generated}", body),
        Spacer(1, 6),
        Paragraph("Application", heading),
        _table([
            ["Field", "Value"],
            ["File name", _p(scan.get("original_filename", ""), small)],
            ["Package", _p(scan.get("package_name") or "Not available", small)],
            ["Version", _p(scan.get("version_name") or "Not available", small)],
            ["Analysis mode", _p(scan.get("analysis_type") or ("static" if scan.get("mobsf_hash") else "Not recorded"), small)],
            ["SHA-256", _p(scan.get("sha256", ""), small)],
            ["Scan status", _p(scan.get("status", ""), small)],
            ["Tool versions", _p(", ".join(f"{k} {v}" for k, v in tool_versions.items()) or "Not recorded", small)],
        ], [45 * mm, 120 * mm]),
        Spacer(1, 8),
        Paragraph("Executive summary", heading),
    ]

    counts = {sev: 0 for sev in SEVERITIES}
    for finding in findings:
        counts[finding.get("severity", "Informational")] = counts.get(finding.get("severity", "Informational"), 0) + 1
    confirmed = sum(1 for f in findings if f.get("verification_status") == "confirmed")
    analysis_mode = scan.get("analysis_type") or "static"
    provider = scan.get("provider") or ("MobSF" if scan.get("mobsf_hash") else "scanner")
    story += [
        _p(f"{len(findings)} {analysis_mode} finding(s) were normalised from {provider}. "
           f"{confirmed} finding(s) have been confirmed by an analyst. Automated findings are scanner output "
           "and are not proof of exploitability unless confirmed.", body),
        Spacer(1, 4),
        _table([["Severity", "Count"]] + [[sev, str(counts.get(sev, 0))] for sev in SEVERITIES], [60 * mm, 40 * mm]),
        Spacer(1, 8),
        Paragraph("Findings", heading),
    ]

    story += [Spacer(1, 8), Paragraph("Assessment scope", heading)]
    story.append(_p(
        "This report covers static APK inspection through the configured scanner. AndroidSec does not install "
        "or run the application, perform device/runtime tests, or actively send traffic to discovered endpoints. "
        "Findings are automated signals and require analyst review.",
        body,
    ))
    provider_summary = scan.get("provider_report_summary") or {}
    coverage = provider_summary.get("control_coverage") or {}
    network_coverage = provider_summary.get("network_coverage") or {}
    if coverage.get("total_controls") is not None:
        story.append(_p(
            f"GoMobSec reported static control coverage of {coverage.get('tested_controls', 0)} "
            f"of {coverage['total_controls']} controls ({coverage.get('tested_percentage', 'not reported')}%).",
            small,
        ))
    if network_coverage.get("discovered") is not None:
        story.append(_p(
            f"GoMobSec reported {network_coverage['discovered']} network reference(s) in the APK. "
            "AndroidSec did not connect to or test those endpoints.",
            small,
        ))

    finding_rows = [["Severity", "Title", "Category", "Verification", "Location"]]
    for f in findings:
        location = f.get("provider_analysis", {}).get("location") or f.get("component") or f.get("file_path") or f.get("endpoint") or ""
        finding_rows.append([
            f.get("severity", ""), _p(f.get("title", ""), small), _p(f.get("category", ""), small),
            _p(f.get("verification_status", ""), small), _p(location, small),
        ])
    story.append(_table(finding_rows, [24 * mm, 64 * mm, 28 * mm, 28 * mm, 35 * mm]) if findings
                 else _p("No findings were recorded for this scan.", body))
    for finding in findings:
        story.append(Spacer(1, 5))
        story.append(_p(f"{finding.get('severity', '')}: {finding.get('title', '')}", small))
        details = [
            f"Description: {finding.get('description') or 'Not provided.'}",
            f"Location: {finding.get('provider_analysis', {}).get('location') or finding.get('file_path') or finding.get('component') or finding.get('endpoint') or 'Not provided.'}",
            f"CWE: {finding.get('cwe') or 'Not provided.'} · CVSS: {finding.get('cvss_score') if finding.get('cvss_score') is not None else 'Not provided.'}",
            f"Evidence: {finding.get('evidence_summary') or 'Not provided.'}",
            f"Remediation: {finding.get('recommendation') or 'Not provided.'}",
        ]
        for detail in details:
            story.append(_p(detail, small))

    story += [Spacer(1, 8), Paragraph("Analyst-provided observations", heading)]
    if evidence:
        ev_rows = [["Type", "Title", "Observed behaviour", "Notes (redacted)"]]
        for e in evidence:
            ev_rows.append([_p(e.get("type", ""), small), _p(e.get("title", ""), small),
                            _p(e.get("observed_behavior", ""), small), _p(truncate(e.get("notes"), 300), small)])
        story.append(_table(ev_rows, [28 * mm, 44 * mm, 36 * mm, 57 * mm]))
    else:
        story.append(_p("No analyst-provided observations were attached to this static scan.", body))

    if correlations:
        story += [Spacer(1, 8), Paragraph("Analyst-reviewed relationships", heading)]
        for c in correlations:
            story.append(_p(f"[{c.get('status', '')}] {c.get('rule_id', '')}: {c.get('match_reason', '')} "
                            f"Analyst note: {c.get('review_note') or 'none'}", small))
            story.append(Spacer(1, 3))

    story += [Spacer(1, 8), Paragraph("AI-generated remediation (advisory only)", heading),
              _p("The text below was generated by a language model from scanner data and is advisory. "
                 "It has not been tested against the application and does not confirm any vulnerability.", small),
              Spacer(1, 4)]
    if remediations:
        for finding_id, rem in remediations.items():
            story.append(_p(f"{rem.get('severity', '')}: {rem.get('finding_title') or f'Finding {finding_id}'}", small))
            story.append(_p(rem.get("summary", ""), body))
            if rem.get("why_it_matters"):
                story.append(_p(f"Why it matters: {rem['why_it_matters']}", small))
            if rem.get("potential_impact"):
                story.append(_p(f"Potential impact: {rem['potential_impact']}", small))
            for step in rem.get("verification_steps", []):
                story.append(_p("Verify: " + step, small))
            for fix in rem.get("recommended_fixes", []):
                story.append(_p("Fix: " + fix, small))
            if rem.get("code_example"):
                story.append(_p("Illustrative example: " + rem["code_example"], small))
            if rem.get("limitations"):
                story.append(_p(f"Limitations: {rem['limitations']}", small))
            story.append(_p(f"Model: {rem.get('model_name', '')} · Generated: {rem.get('generated_at', '')}", small))
            story.append(Spacer(1, 4))
    else:
        story.append(_p("No AI remediation has been generated for this scan.", body))

    story += [Spacer(1, 8), Paragraph("Limitations and review notes", heading),
              _p("Provider findings are generated automatically and may include false positives. AI output is "
                 "advisory and has not been tested against the application. Review scanner evidence and verify fixes "
                 "manually. Only intentionally vulnerable or authorised applications should be assessed. "
                 "Secrets are redacted from this report.", body)]

    path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title="AndroidSec Assessment Report", author="AndroidSec")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return path
