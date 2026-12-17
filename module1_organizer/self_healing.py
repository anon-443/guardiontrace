"""Autonomous self-healing response: quarantine, incident reports, and heightened scrutiny."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from module2_investigator.logger import log_event

APP_ROOT = Path(__file__).resolve().parent.parent
QUARANTINE_DIR = APP_ROOT / "quarantine"
REPORT_DIR = APP_ROOT / "reports" / "incident_reports"
MANIFEST = APP_ROOT / "_QUARANTINE" / "quarantine_manifest.json"
STATUS_FILE = APP_ROOT / "_QUARANTINE" / "self_healing_status.json"

DEFAULT_EMBEDDING_THRESHOLD = 0.75
HEIGHTENED_EMBEDDING_THRESHOLD = float(
    os.getenv("GUARDIANTRACE_HEIGHTENED_EMBEDDING_THRESHOLD", "0.58")
)
HEIGHTENED_FILE_LIMIT = 5

_STATE_LOCK = threading.RLock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_state() -> dict[str, Any]:
    return {
        "heightened_scrutiny": {
            "active": False,
            "remaining": 0,
            "limit": HEIGHTENED_FILE_LIMIT,
            "embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
            "baseline_embedding_threshold": DEFAULT_EMBEDDING_THRESHOLD,
            "effective_embedding_threshold": DEFAULT_EMBEDDING_THRESHOLD,
            "regex_mode": "baseline",
        },
        "last_trigger": None,
        "incidents": [],
    }


def _load_state_locked() -> dict[str, Any]:
    state = _default_state()
    if not STATUS_FILE.is_file():
        return state
    try:
        disk = json.loads(STATUS_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return state
    if not isinstance(disk, dict):
        return state
    heightened = disk.get("heightened_scrutiny")
    if isinstance(heightened, dict):
        state["heightened_scrutiny"].update(heightened)
    if isinstance(disk.get("last_trigger"), dict):
        state["last_trigger"] = disk["last_trigger"]
    if isinstance(disk.get("incidents"), list):
        state["incidents"] = [row for row in disk["incidents"] if isinstance(row, dict)][:20]
    return state


def _save_state_locked(state: dict[str, Any]) -> None:
    try:
        STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
        temp = STATUS_FILE.with_suffix(".json.tmp")
        temp.write_text(json.dumps(state, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        os.replace(temp, STATUS_FILE)
    except OSError:
        pass


def _snapshot_locked(state: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(state, ensure_ascii=False, default=str))


def _safe_log(event_type: str, data: dict[str, Any]) -> None:
    try:
        log_event(event_type, data)
    except Exception:
        pass


def get_self_healing_status() -> dict[str, Any]:
    with _STATE_LOCK:
        state = _load_state_locked()
        return _snapshot_locked(state)


def get_heightened_settings() -> dict[str, Any]:
    with _STATE_LOCK:
        state = _load_state_locked()
        return dict(state["heightened_scrutiny"])


def is_heightened_scrutiny_active() -> bool:
    return bool(get_heightened_settings().get("active"))


def activate_heightened_scrutiny(trigger_file: str, reason: str = "") -> dict[str, Any]:
    now = _utc_now()
    with _STATE_LOCK:
        state = _load_state_locked()
        previous = dict(state["heightened_scrutiny"])
        state["heightened_scrutiny"] = {
            "active": True,
            "remaining": HEIGHTENED_FILE_LIMIT,
            "limit": HEIGHTENED_FILE_LIMIT,
            "embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
            "baseline_embedding_threshold": DEFAULT_EMBEDDING_THRESHOLD,
            "effective_embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
            "regex_mode": "strict",
            "activated_at": now,
            "updated_at": now,
            "trigger_file": trigger_file,
            "reason": reason,
        }
        _save_state_locked(state)
        snapshot = dict(state["heightened_scrutiny"])
        was_active = bool(previous.get("active"))
        previous_remaining = int(previous.get("remaining", 0) or 0)
    _safe_log("heightened_scrutiny_activated", {
        "file": trigger_file,
        "reason": reason,
        "remaining": HEIGHTENED_FILE_LIMIT,
        "limit": HEIGHTENED_FILE_LIMIT,
        "embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
        "baseline_embedding_threshold": DEFAULT_EMBEDDING_THRESHOLD,
        "regex_mode": "strict",
        "reset": was_active,
        "previous_remaining": previous_remaining,
        "activated_at": now,
    })
    return snapshot


def consume_heightened_scrutiny(file_path: str) -> dict[str, Any]:
    now = _utc_now()
    with _STATE_LOCK:
        state = _load_state_locked()
        heightened = dict(state["heightened_scrutiny"])
        if not heightened.get("active") or int(heightened.get("remaining", 0) or 0) <= 0:
            return heightened
        remaining = max(0, int(heightened.get("remaining", 0) or 0) - 1)
        active = remaining > 0
        heightened.update({
            "active": active,
            "remaining": remaining,
            "limit": HEIGHTENED_FILE_LIMIT,
            "embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
            "effective_embedding_threshold": (
                HEIGHTENED_EMBEDDING_THRESHOLD if active else DEFAULT_EMBEDDING_THRESHOLD
            ),
            "regex_mode": "strict" if active else "baseline",
            "updated_at": now,
            "last_processed_file": file_path,
        })
        if not active:
            heightened["reverted_at"] = now
        state["heightened_scrutiny"] = heightened
        _save_state_locked(state)
        snapshot = dict(heightened)
    if active:
        _safe_log("heightened_scrutiny_decremented", {
            "file": file_path,
            "remaining": remaining,
            "limit": HEIGHTENED_FILE_LIMIT,
            "active": True,
            "embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
        })
    else:
        _safe_log("heightened_scrutiny_reverted", {
            "file": file_path,
            "remaining": 0,
            "limit": HEIGHTENED_FILE_LIMIT,
            "active": False,
            "baseline_embedding_threshold": DEFAULT_EMBEDDING_THRESHOLD,
            "reason": "Five files processed under heightened scrutiny; baseline thresholds restored.",
            "reverted_at": now,
        })
    return snapshot


def _sha256(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._-")
    return cleaned or "quarantined_file"


def _normalize_evidence(evidence: Any, default_mitre: str) -> list[dict[str, Any]]:
    if not isinstance(evidence, list):
        return []
    normalized: list[dict[str, Any]] = []
    for raw in evidence:
        if not isinstance(raw, dict):
            continue
        item: dict[str, Any] = {
            "line_number": raw.get("line_number"),
            "line": raw.get("line") or "",
            "label": raw.get("label") or raw.get("severity") or "",
            "pattern": raw.get("pattern") or raw.get("feature") or "",
            "detail": raw.get("detail") or "",
            "mitre_id": raw.get("mitre_id") or default_mitre,
        }
        for key in ("similarity", "matched_reference", "threshold", "risk_weight", "source"):
            if raw.get(key) is not None:
                item[key] = raw[key]
        normalized.append(item)
    return normalized[:50]


def _load_manifest_rows() -> list[dict[str, Any]]:
    if not MANIFEST.is_file():
        return []
    try:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    if isinstance(data, dict):
        for key in ("files", "quarantined_files", "items", "manifest"):
            rows = data.get(key)
            if isinstance(rows, list):
                return [row for row in rows if isinstance(row, dict)]
    return []


def _upsert_manifest(row: dict[str, Any]) -> None:
    try:
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        rows = _load_manifest_rows()
        rows = [
            existing for existing in rows
            if not (
                existing.get("auto_quarantined")
                and existing.get("path") == row.get("path")
            )
        ]
        rows.append(row)
        MANIFEST.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def _pdf_text(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.encode("latin-1", "replace").decode("latin-1")
    return escape(text)


def _generate_incident_report(incident: dict[str, Any], output_path: Path) -> str:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=f"GuardianTrace Incident Report - {incident.get('incident_id', '')}",
        author="GuardianTrace",
    )
    styles = getSampleStyleSheet()
    body = ParagraphStyle("BodySmall", parent=styles["BodyText"], fontSize=9, leading=12)
    cell = ParagraphStyle("Cell", parent=body, fontSize=8, leading=10, splitLongWords=1)
    header_cell = ParagraphStyle("HeaderCell", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    code = ParagraphStyle("Code", parent=cell, fontName="Courier", fontSize=7.5, leading=9.5, splitLongWords=1)
    heading = ParagraphStyle("HeadingSmall", parent=styles["Heading2"], fontSize=12, spaceBefore=8, spaceAfter=5)
    story: list[Any] = [
        Paragraph("GuardianTrace Incident Report", styles["Title"]),
        Paragraph("Autonomous Self-Healing / Auto-Quarantine Response", styles["Heading3"]),
        Spacer(1, 8),
        Paragraph(f"<b>Incident ID:</b> {_pdf_text(incident.get('incident_id'))}", body),
        Paragraph(f"<b>Timestamp (UTC ISO-8601):</b> {_pdf_text(incident.get('timestamp'))}", body),
        Spacer(1, 8),
    ]

    metadata = [
        ["Field", "Recorded value"],
        ["Original filename", _pdf_text(incident.get("filename"))],
        ["Original path", _pdf_text(incident.get("original_path"))],
        ["Quarantine path", _pdf_text(incident.get("quarantine_path"))],
        ["SHA-256", _pdf_text(incident.get("sha256") or "Unavailable")],
        ["Detection source", _pdf_text(incident.get("detection_source"))],
        ["Verdict", _pdf_text(incident.get("verdict"))],
        ["MITRE ATLAS ID", _pdf_text(incident.get("mitre_id"))],
        ["Risk score", _pdf_text(incident.get("risk_score"))],
        ["Detection reason", _pdf_text(incident.get("reason"))],
        ["Action taken", _pdf_text(incident.get("action_taken"))],
    ]
    meta_table = Table(
        [[Paragraph(str(a), header_cell if row_index == 0 else cell), Paragraph(str(b), header_cell if row_index == 0 else cell)]
         for row_index, (a, b) in enumerate(metadata)],
        colWidths=[42 * mm, 132 * mm],
        repeatRows=1,
    )
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#f1f5f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([meta_table, Spacer(1, 10)])

    story.append(Paragraph("Exact Evidence Lines", heading))
    evidence_rows = [["Line #", "Label / Pattern", "MITRE ID", "Exact evidence line and detail"]]
    for item in incident.get("evidence_lines", []) or []:
        line_no = item.get("line_number")
        pattern_label = " / ".join(
            part for part in (str(item.get("label") or ""), str(item.get("pattern") or "")) if part
        )
        detail_parts = []
        if item.get("detail"):
            detail_parts.append(f"<b>Detail:</b> {_pdf_text(item.get('detail'))}")
        if item.get("similarity") is not None:
            detail_parts.append(
                f"<b>Embedding similarity:</b> {_pdf_text(item.get('similarity'))}"
                + (
                    f" (reference: {_pdf_text(item.get('matched_reference'))})"
                    if item.get("matched_reference") else ""
                )
            )
        line_html = f"<b>Line {_pdf_text(line_no) if line_no is not None else '?'}:</b> <font name='Courier'>{_pdf_text(item.get('line'))}</font>"
        if detail_parts:
            line_html += "<br/>" + "<br/>".join(detail_parts)
        evidence_rows.append([
            Paragraph(_pdf_text(line_no if line_no is not None else "?"), cell),
            Paragraph(_pdf_text(pattern_label or "Evidence"), cell),
            Paragraph(_pdf_text(item.get("mitre_id") or incident.get("mitre_id")), cell),
            Paragraph(line_html, cell),
        ])
    if len(evidence_rows) == 1:
        evidence_rows.append(["?", "No line evidence supplied", _pdf_text(incident.get("mitre_id")), "See detection reason above."])
    evidence_table = Table(
        [[Paragraph(str(cell_value), header_cell) for cell_value in row] for row in evidence_rows[:1]]
        + [[row[0], row[1], row[2], row[3]] for row in evidence_rows[1:]],
        colWidths=[14 * mm, 36 * mm, 24 * mm, 100 * mm],
        repeatRows=1,
    )
    evidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#134e4a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([evidence_table, Spacer(1, 10)])
    story.append(Paragraph("Autonomous Response Policy", heading))
    story.append(Paragraph(
        f"After this detection, the next {HEIGHTENED_FILE_LIMIT} files processed are placed under "
        f"heightened scrutiny: embedding similarity threshold lowered from "
        f"{DEFAULT_EMBEDDING_THRESHOLD:.2f} to {HEIGHTENED_EMBEDDING_THRESHOLD:.2f} and stricter "
        f"instruction-detection regex rules enabled. The policy automatically reverts to baseline "
        f"after {HEIGHTENED_FILE_LIMIT} files are processed.",
        body,
    ))
    doc.build(story)
    return str(output_path)


def trigger_auto_quarantine(
    file_path: str,
    *,
    detection_source: str,
    reason: str,
    mitre_id: str | None = None,
    verdict: str = "UNTRUSTED",
    risk_score: int | float | None = None,
    category: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    filename: str | None = None,
) -> dict[str, Any] | None:
    """Copy a flagged file into quarantine, write an incident PDF, and activate scrutiny."""
    source = Path(file_path)
    if not source.is_file():
        return None

    timestamp = _utc_now()
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%S.%fZ")
    incident_id = f"{stamp}-{uuid.uuid4().hex[:8]}"
    mitre = str(mitre_id or "SAFE-00")
    file_name = filename or source.name
    reason_text = str(reason or f"File flagged as {verdict} by {detection_source}")

    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    quarantine_name = f"{stamp}_{_safe_filename(file_name)}"
    destination = QUARANTINE_DIR / quarantine_name
    counter = 2
    while destination.exists():
        destination = QUARANTINE_DIR / f"{stamp}-{counter}_{_safe_filename(file_name)}"
        counter += 1
    shutil.copy2(source, destination)
    digest = _sha256(destination)
    normalized_evidence = _normalize_evidence(evidence, mitre)

    report_path = REPORT_DIR / f"incident_report_{incident_id}.pdf"
    action_taken = (
        f"Copied the flagged file into quarantine as {destination.name}; blocked the original from "
        f"organization; generated incident report {report_path.name}; activated heightened scrutiny "
        f"for the next {HEIGHTENED_FILE_LIMIT} files (embedding threshold "
        f"{HEIGHTENED_EMBEDDING_THRESHOLD:.2f}, stricter regex rules)."
    )
    incident: dict[str, Any] = {
        "incident_id": incident_id,
        "timestamp": timestamp,
        "filename": file_name,
        "original_path": str(source),
        "quarantine_path": str(destination),
        "quarantine_filename": destination.name,
        "sha256": digest,
        "detection_source": detection_source,
        "verdict": str(verdict or "UNTRUSTED").upper(),
        "mitre_id": mitre,
        "risk_score": int(risk_score or 0),
        "category": category or "Other",
        "reason": reason_text,
        "action_taken": action_taken,
        "evidence_lines": normalized_evidence,
        "evidence_line_numbers": [
            item.get("line_number") for item in normalized_evidence if item.get("line_number") is not None
        ],
        "report_path": str(report_path),
        "report_filename": report_path.name,
        "report_url": f"/api/self-healing/incidents/{incident_id}/pdf",
        "heightened_limit": HEIGHTENED_FILE_LIMIT,
        "embedding_threshold": HEIGHTENED_EMBEDDING_THRESHOLD,
    }
    try:
        _generate_incident_report(incident, report_path)
        incident["report_generated"] = report_path.is_file()
    except Exception as exc:
        incident["report_generated"] = False
        incident["report_error"] = str(exc)
        _safe_log("incident_report_failed", {
            "incident_id": incident_id,
            "file": str(source),
            "error": str(exc),
        })

    manifest_row = {
        "file": file_name,
        "path": str(source),
        "sha256": digest,
        "mitre_id": mitre,
        "risk_score": int(risk_score or 0),
        "verdict": incident["verdict"],
        "category": incident["category"],
        "reason": reason_text,
        "quarantined_at": timestamp,
        "quarantine_path": str(destination),
        "quarantine_file": destination.name,
        "incident_id": incident_id,
        "incident_report": report_path.name,
        "report_path": str(report_path),
        "report_url": incident["report_url"],
        "evidence_lines": normalized_evidence,
        "evidence_line_numbers": incident["evidence_line_numbers"],
        "action_taken": action_taken,
        "detection_source": detection_source,
        "auto_quarantined": True,
    }
    _upsert_manifest(manifest_row)

    with _STATE_LOCK:
        state = _load_state_locked()
        state["last_trigger"] = incident
        history = [row for row in state.get("incidents", []) if isinstance(row, dict)]
        history.insert(0, incident)
        state["incidents"] = history[:20]
        _save_state_locked(state)

    _safe_log("auto_quarantine_triggered", {
        "incident_id": incident_id,
        "file": str(source),
        "filename": file_name,
        "quarantine_path": str(destination),
        "quarantine_file": destination.name,
        "sha256": digest,
        "verdict": incident["verdict"],
        "mitre_id": mitre,
        "risk_score": int(risk_score or 0),
        "category": incident["category"],
        "detection_source": detection_source,
        "reason": reason_text,
        "action_taken": action_taken,
        "evidence_line_numbers": incident["evidence_line_numbers"],
        "evidence_lines": normalized_evidence[:20],
        "report_path": str(report_path),
        "report_url": incident["report_url"],
        "timestamp": timestamp,
    })
    activate_heightened_scrutiny(str(source), reason_text)
    return incident


def get_incident_report_path(incident_id: str) -> Path | None:
    if not incident_id or not re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", incident_id):
        return None
    candidate = (REPORT_DIR / f"incident_report_{incident_id}.pdf").resolve()
    try:
        candidate.relative_to(REPORT_DIR.resolve())
    except ValueError:
        return None
    return candidate if candidate.is_file() else None
