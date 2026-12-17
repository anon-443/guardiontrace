from __future__ import annotations

import copy
import io
import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default as email_default
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend" / "index.html"
MANIFEST = ROOT / "_QUARANTINE" / "quarantine_manifest.json"
VAULT = ROOT / "Confidential_Vault"
REPORTS = ROOT / "reports"

app = FastAPI(title="GuardianTrace API", version="1.0.0")

# This dashboard is intended for a local, single-process run. Job state is held
# in memory and never writes organizer or investigator data outside their APIs.
_scan_jobs: dict[str, dict[str, Any]] = {}
_latest_report: Path | None = None
_job_lock = threading.RLock()
_report_lock = threading.RLock()

PIPELINE_STAGES = [
    "Deep File Scan",
    "RAG Retrieval",
    "Organizer AI",
    "Security Critic",
    "Guard & Quarantine",
]


class ScanRequest(BaseModel):
    folder_path: str = Field(default="data/live_demo", min_length=1, max_length=2048)


class ExecuteRequest(BaseModel):
    scan_id: str = Field(min_length=1)


class InvestigationRequest(BaseModel):
    description: str = Field(default="", max_length=8000)


class SanitizeRequest(BaseModel):
    file_path: str = Field(min_length=1, max_length=4096)


class CopilotRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


class FirewallScanRequest(BaseModel):
    text: str | None = Field(default=None, max_length=500_000)
    content: str | None = Field(default=None, max_length=500_000)
    file_path: str | None = Field(default=None, max_length=4096)
    filename: str | None = Field(default=None, max_length=512)
    chunk_size: int = Field(default=600, ge=100, le=4000)
    chunk_overlap: int = Field(default=80, ge=0, le=2000)


def _backend_organizer():
    try:
        from module1_organizer.agent import build_organizer_graph
    except Exception as exc:
        raise RuntimeError(f"Organizer backend is unavailable: {exc}") from exc
    return build_organizer_graph


def _backend_investigator():
    try:
        from module2_investigator.investigator import investigate
        from module2_investigator.logger import read_log, clear_log
        from module2_investigator.report_generator import generate_report
    except Exception as exc:
        raise RuntimeError(f"Forensics backend is unavailable: {exc}") from exc
    return investigate, read_log, clear_log, generate_report


def _get_job(scan_id: str) -> dict[str, Any]:
    with _job_lock:
        job = _scan_jobs.get(scan_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return copy.deepcopy(job)


def _set_job(scan_id: str, **values: Any) -> None:
    with _job_lock:
        job = _scan_jobs.get(scan_id)
        if job is not None:
            job.update(values)


def _latest_completed_job() -> dict[str, Any] | None:
    with _job_lock:
        for job in reversed(list(_scan_jobs.values())):
            if job.get("status") in ("completed", "executed") and isinstance(job.get("state"), dict):
                return copy.deepcopy(job)
    return None


def _known_scanned_file(file_path: str) -> tuple[Path, dict[str, Any]]:
    job = _latest_completed_job()
    if job is None:
        raise HTTPException(status_code=409, detail="Complete a scan before selecting a file")
    state = job["state"]
    known = set()
    for value in state.get("files", []) if isinstance(state.get("files"), list) else []:
        if isinstance(value, str):
            known.add(str(Path(value).expanduser().resolve()))
    for key in ("file_data", "plan"):
        rows = state.get(key, [])
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict):
                    value = row.get("original", row.get("source"))
                    if isinstance(value, str):
                        known.add(str(Path(value).expanduser().resolve()))
    candidate = Path(file_path).expanduser().resolve()
    if str(candidate) not in known or not candidate.is_file():
        raise HTTPException(status_code=404, detail="File is not present in the latest completed scan")
    return candidate, job


_REDACTION_RULES = (
    ("CNIC", re.compile(r"\b\d{5}-\d{7}-\d\b")),
    ("API_KEY", re.compile(r"(?i)(?<![A-Za-z0-9])(?:api[_ -]?key|access[_ -]?key|secret[_ -]?key|client[_ -]?secret)\b\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{8,}[\"']?")),
    ("SECRET", re.compile(r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd|token|bearer)\b\s*[:=]\s*[\"']?[^\s\"']{6,}")),
    ("SECRET", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("EMAIL", re.compile(r"\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,190}\.[A-Z]{2,24}\b", re.I)),
    ("PHONE", re.compile(r"\b(?:(?:\+?\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4})\b", re.I)),
)


def _redact_sensitive_text(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    safe = text
    for label, pattern in _REDACTION_RULES:
        safe, count = pattern.subn(f"[REDACTED_{label}]", safe)
        if count:
            counts[label] = counts.get(label, 0) + count
    return safe, counts


def _verify_audit_chain() -> dict[str, Any]:
    try:
        from verify_chain import verify_chain

        return verify_chain()
    except Exception as exc:
        return {"valid": False, "checked": 0, "legacy_count": 0, "error": str(exc), "current_hash": None}


def _chain_status(entries: list[Any], chain: dict[str, Any]) -> bool | None:
    if not entries:
        return None
    return bool(chain.get("valid"))


def _run_scan(scan_id: str, folder_path: str) -> None:
    _set_job(scan_id, status="running", progress=2, stage_index=0, stage=PIPELINE_STAGES[0], message="Preparing scan…")
    initial_state = {
        "folder_path": folder_path,
        "files": [],
        "firewall": [],
        "file_data": [],
        "plan": [],
        "approved": False,
        "results": [],
        "auto_quarantined": [],
        "classification_complete": False,
    }
    try:
        build_organizer_graph = _backend_organizer()
        graph = build_organizer_graph()
        latest_state: dict[str, Any] | None = None
        event_count = 0
        stream = getattr(graph, "stream", None)
        if callable(stream):
            for event in stream(initial_state, stream_mode="values"):
                if isinstance(event, dict):
                    latest_state = event
                stage_index = min(event_count, len(PIPELINE_STAGES) - 1)
                event_count += 1
                _set_job(
                    scan_id,
                    progress=min(94, max(8, int(event_count * 90 / len(PIPELINE_STAGES)))),
                    stage_index=stage_index,
                    stage=PIPELINE_STAGES[stage_index],
                    message=f"{PIPELINE_STAGES[stage_index]} in progress…",
                    state=copy.deepcopy(latest_state) if latest_state is not None else None,
                )
        else:
            latest_state = graph.invoke(initial_state)
        if latest_state is None:
            # Some graph implementations may not emit stream values.
            latest_state = graph.invoke(initial_state)
        _set_job(
            scan_id,
            status="completed",
            progress=100,
            stage_index=len(PIPELINE_STAGES) - 1,
            stage=PIPELINE_STAGES[-1],
            message="Security audit prepared",
            state=latest_state,
        )
    except Exception as exc:
        _set_job(scan_id, status="failed", message=str(exc), error=str(exc))


def _run_execute(scan_id: str) -> None:
    try:
        job = _get_job(scan_id)
        if job.get("status") not in ("completed", "queued_execution") or not isinstance(job.get("state"), dict):
            raise ValueError("Scan must complete successfully before execution")
        state = copy.deepcopy(job["state"])
        state["approved"] = True
        _set_job(scan_id, status="executing", progress=5, message="Executing approved actions…")
        build_organizer_graph = _backend_organizer()
        final_state = build_organizer_graph().invoke(state)
        results = final_state.get("results", []) if isinstance(final_state, dict) else []
        _set_job(
            scan_id,
            status="executed",
            progress=100,
            message="Approved organization actions completed",
            state=final_state,
            result_count=len(results) if isinstance(results, list) else 0,
        )
    except Exception as exc:
        _set_job(scan_id, status="failed", message=str(exc), error=str(exc))


def _manifest_rows() -> list[dict[str, Any]]:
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
            if isinstance(rows, dict):
                rows = list(rows.values())
            if isinstance(rows, list):
                return [row for row in rows if isinstance(row, dict)]
    return []


def _integrity_status(value: Any) -> bool | None:
    if isinstance(value, dict):
        for key in ("chain_valid", "hash_chain_valid", "integrity_verified", "verified"):
            if isinstance(value.get(key), bool):
                return value[key]
        for key in ("integrity", "hash_chain_integrity", "chain_integrity", "verification"):
            field = value.get(key)
            if isinstance(field, bool):
                return field
            if isinstance(field, str):
                text = field.lower()
                if any(word in text for word in ("tamper", "invalid", "failed", "broken")):
                    return False
                if any(word in text for word in ("verified", "intact", "valid")):
                    return True
            found = _integrity_status(field)
            if found is not None:
                return found
        for field in value.values():
            found = _integrity_status(field)
            if found is not None:
                return found
    elif isinstance(value, list):
        for field in value:
            found = _integrity_status(field)
            if found is not None:
                return found
    elif isinstance(value, str):
        text = value.lower()
        if "tampering detected" in text or "integrity failed" in text:
            return False
    return None


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    if not FRONTEND.is_file():
        raise HTTPException(status_code=500, detail="frontend/index.html is missing")
    return HTMLResponse(FRONTEND.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "GuardianTrace API"}


@app.post("/api/firewall/scan")
def firewall_scan(request: FirewallScanRequest) -> dict[str, Any]:
    from module1_organizer.injection_detector import optional_llm_explanation, scan_text_chunks
    from module1_organizer import self_healing

    text = request.text if request.text is not None else request.content
    source = request.filename or "text"
    scan_path: Path | None = None
    if text is None and request.file_path:
        path = Path(request.file_path).expanduser()
        if not path.is_file():
            raise HTTPException(status_code=404, detail="File not found for firewall scan")
        if path.stat().st_size > 25 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="File is too large for firewall scan (25 MB limit)")
        try:
            from module1_organizer.file_reader import read_file

            text = read_file(str(path)).get("text", "")
        except Exception:
            text = path.read_text(encoding="utf-8", errors="replace")
        source = request.filename or path.name
        scan_path = path
    if text is None:
        raise HTTPException(status_code=422, detail="Provide text, content, or file_path to scan")
    scrutiny = self_healing.get_heightened_settings()
    heightened = bool(scrutiny.get("active"))
    threshold = scrutiny.get("effective_embedding_threshold") if heightened else None
    result = scan_text_chunks(
        text,
        source=source,
        chunk_size=request.chunk_size,
        overlap=request.chunk_overlap,
        embedding_threshold=threshold,
        heightened=heightened,
    )
    result["blocking_mode"] = "deterministic_rules"
    triggered = None
    if scan_path is not None and str(result.get("verdict", "")).upper() == "UNTRUSTED":
        evidence = result.get("evidence", []) if isinstance(result.get("evidence"), list) else []
        untrusted_lines = sorted({
            item.get("line_number")
            for item in evidence
            if isinstance(item, dict)
            and str(item.get("label", "")).upper() == "UNTRUSTED"
            and item.get("line_number") is not None
        })
        mitre = result.get("mitre_id") or "AML.T0051"
        reason = (
            f"Blocked by firewall file scan ({mitre}) at line(s) {untrusted_lines or ['?']}: "
            "untrusted prompt-injection content"
        )
        triggered = self_healing.trigger_auto_quarantine(
            str(scan_path),
            detection_source="file_scanner",
            reason=reason,
            mitre_id=mitre,
            verdict="UNTRUSTED",
            evidence=evidence,
            filename=scan_path.name,
        )
        if triggered:
            result["auto_quarantine"] = triggered
    if triggered:
        result["self_healing"] = self_healing.get_self_healing_status()
    elif scan_path is not None and heightened:
        self_healing.consume_heightened_scrutiny(str(scan_path))
        result["self_healing"] = self_healing.get_self_healing_status()
    explanation = optional_llm_explanation(result)
    if explanation:
        result["explanation"] = explanation
    return jsonable_encoder(result)


@app.post("/api/redteam/run")
def redteam_run() -> dict[str, Any]:
    from benchmark.redteam_evaluator import run_redteam_evaluation

    try:
        return jsonable_encoder(run_redteam_evaluation())
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Red-team evaluation failed: {exc}") from exc


@app.get("/api/benchmark/paraphrase-robustness")
def paraphrase_robustness() -> dict[str, Any]:
    from benchmark.paraphrase_evaluator import run_paraphrase_robustness

    try:
        return jsonable_encoder(run_paraphrase_robustness())
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Paraphrase robustness evaluation failed: {exc}") from exc


@app.post("/api/scan", status_code=202)
def start_scan(request: ScanRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
    folder_path = request.folder_path.strip()
    if not folder_path:
        raise HTTPException(status_code=422, detail="folder_path must not be blank")
    scan_id = uuid.uuid4().hex
    with _job_lock:
        _scan_jobs[scan_id] = {
            "scan_id": scan_id,
            "status": "queued",
            "progress": 0,
            "stage_index": 0,
            "stage": PIPELINE_STAGES[0],
            "message": "Scan queued",
            "folder_path": folder_path,
            "state": None,
        }
    background_tasks.add_task(_run_scan, scan_id, folder_path)
    return {"scan_id": scan_id, "status": "queued", "message": "Scan started"}


@app.get("/api/browse-folder")
def browse_folder() -> dict[str, str]:
    """Open a native picker on the machine hosting this local API."""
    root = None
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        home = Path.home()
        downloads = home / "Downloads"
        selected = filedialog.askdirectory(
            parent=root,
            initialdir=str(downloads if downloads.is_dir() else home),
            title="Choose a folder to scan",
            mustexist=True,
        )
        return {"path": str(Path(selected).expanduser().resolve()) if selected else ""}
    except Exception as exc:
        # A headless server cannot display a native window; keep the UI usable
        # by returning an empty path so users can enter or upload files instead.
        return {"path": "", "message": f"Native folder picker unavailable: {exc}"}
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass


@app.get("/api/system-paths")
def system_paths() -> dict[str, str]:
    home = Path.home()
    paths = {
        "Downloads": home / "Downloads",
        "Desktop": home / "Desktop",
        "Documents": home / "Documents",
        "Demo Folder": ROOT / "data" / "live_demo",
    }
    return {name: str(path.expanduser().resolve()) for name, path in paths.items()}


async def _multipart_uploads(request: Request) -> list[UploadFile]:
    """Read browser multipart uploads without requiring an extra parser package."""
    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("multipart/form-data"):
        raise HTTPException(status_code=415, detail="Expected a multipart file upload")
    body = await request.body()
    message = BytesParser(policy=email_default).parsebytes(
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("ascii", "replace") + body
    )
    if not message.is_multipart():
        raise HTTPException(status_code=400, detail="Malformed multipart upload")
    uploads: list[UploadFile] = []
    for part in message.iter_parts():
        if part.get_content_disposition() != "form-data" or part.get_param("name", header="content-disposition") != "files":
            continue
        filename = part.get_filename()
        if filename is None:
            continue
        payload = part.get_payload(decode=True) or b""
        uploads.append(UploadFile(file=io.BytesIO(payload), filename=filename))
    if not uploads:
        raise HTTPException(status_code=422, detail="Choose one or more files to upload")
    return uploads


@app.post("/api/scan-upload", status_code=202)
async def scan_upload(
    background_tasks: BackgroundTasks,
    uploads: list[UploadFile] = Depends(_multipart_uploads),
) -> dict[str, Any]:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    staging = ROOT / "data" / "uploaded_scans" / f"{stamp}-{uuid.uuid4().hex[:8]}"
    staging.mkdir(parents=True, exist_ok=False)
    try:
        used_names: set[str] = set()
        for upload in uploads:
            filename = (upload.filename or "uploaded_file").replace("\\", "/").rsplit("/", 1)[-1].strip()
            if filename in ("", ".", ".."):
                filename = "uploaded_file"
            stem, suffix = os.path.splitext(filename)
            candidate = filename
            counter = 2
            while candidate.casefold() in used_names:
                candidate = f"{stem}_{counter}{suffix}"
                counter += 1
            used_names.add(candidate.casefold())
            with (staging / candidate).open("wb") as destination:
                while chunk := await upload.read(1024 * 1024):
                    destination.write(chunk)
            await upload.close()
    except Exception as exc:
        for upload in uploads:
            await upload.close()
        import shutil

        shutil.rmtree(staging, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Could not stage uploaded files: {exc}") from exc

    scan_id = uuid.uuid4().hex
    folder_path = str(staging.resolve())
    with _job_lock:
        _scan_jobs[scan_id] = {
            "scan_id": scan_id,
            "status": "queued",
            "progress": 0,
            "stage_index": 0,
            "stage": PIPELINE_STAGES[0],
            "message": f"{len(uploads)} uploaded file(s) queued for scan",
            "folder_path": folder_path,
            "state": None,
        }
    background_tasks.add_task(_run_scan, scan_id, folder_path)
    return {"scan_id": scan_id, "status": "queued", "message": "Uploaded files staged; security scan started"}


@app.post("/api/sanitize-file")
def sanitize_file(request: SanitizeRequest) -> dict[str, Any]:
    source, job = _known_scanned_file(request.file_path)
    if source.stat().st_size > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File is too large for the local sanitization preview (25 MB limit)")
    text_exts = {
        ".txt", ".py", ".js", ".ts", ".tsx", ".jsx", ".ps1", ".bat", ".cmd", ".sh", ".bash",
        ".html", ".htm", ".css", ".scss", ".sql", ".md", ".csv", ".tsv", ".json", ".yaml",
        ".yml", ".log", ".xml", ".toml", ".ini", ".conf", ".java", ".c", ".h", ".cpp", ".go",
        ".rs", ".rb", ".php", ".rtf",
    }
    if source.suffix.lower() in text_exts:
        text = source.read_text(encoding="utf-8-sig", errors="replace")[:500_000]
        output_suffix = source.suffix.lower() or ".txt"
        output_format = "text"
    elif source.suffix.lower() in {".pdf", ".docx", ".xlsx"}:
        try:
            from module1_organizer.file_reader import read_file
            extracted = read_file(str(source)).get("text", "")
        except Exception as exc:
            raise HTTPException(status_code=415, detail=f"Could not extract text for sanitization: {exc}") from exc
        if not extracted or extracted.startswith("[Error reading file:"):
            raise HTTPException(status_code=415, detail="No sanitizable text could be extracted from this file")
        text = extracted[:500_000]
        output_suffix = ".txt"
        output_format = f"sanitized text extraction from {source.suffix.lower()}"
    else:
        raise HTTPException(status_code=415, detail="Sanitization supports text, code, PDF, DOCX, and XLSX files")

    sanitized, counts = _redact_sensitive_text(text)
    target_dir = ROOT / "data" / "sanitized"
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", source.stem).strip("._-") or "file"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    target = target_dir / f"{safe_stem}.sanitized-{stamp}{output_suffix}"
    target.write_text(sanitized, encoding="utf-8")
    return {
        "file_path": str(source),
        "safe_copy_path": str(target.resolve()),
        "scan_id": job.get("scan_id"),
        "output_format": output_format,
        "redaction_count": sum(counts.values()),
        "redactions": counts,
        "original_preview": text[:6000],
        "sanitized_preview": sanitized[:6000],
    }


def _copilot_citations(message: str) -> list[dict[str, Any]]:
    job = _latest_completed_job()
    if job is None:
        return []
    state = job["state"]
    tokens = {token.lower() for token in re.findall(r"[A-Za-z0-9_.-]{3,}", message)}
    actions = state.get("plan", []) if isinstance(state.get("plan"), list) else []

    def relevance(row: dict[str, Any]) -> tuple[int, int]:
        text = " ".join(str(row.get(key, "")) for key in ("source", "category", "mitre_id", "critic_verdict", "critic_reasoning", "reason"))
        found = sum(token in text.lower() for token in tokens)
        return (found, int(row.get("risk_score", 0) or 0))

    ranked = sorted((row for row in actions if isinstance(row, dict)), key=relevance, reverse=True)[:6]
    citations: list[dict[str, Any]] = []
    for index, row in enumerate(ranked, start=1):
        evidence = row.get("xai_evidence", [])
        citations.append({
            "id": f"F{index}", "type": "scan_file", "source": row.get("source", ""),
            "category": row.get("category", "Other"), "mitre_id": row.get("mitre_id", "SAFE-00"),
            "verdict": row.get("critic_verdict", "SAFE"), "risk_score": int(row.get("risk_score", 0) or 0),
            "ai_confidence": int(row.get("ai_confidence", 55) or 55),
            "reasoning": row.get("critic_reasoning", "Heuristic review completed; inspect evidence before acting."),
            "evidence": [
                {"line_number": item.get("line_number"), "feature": item.get("feature"), "mitre_id": item.get("mitre_id")}
                for item in evidence if isinstance(item, dict)
            ][:8],
        })
    for index, row in enumerate(_manifest_rows()[:4], start=1):
        citations.append({"id": f"Q{index}", "type": "quarantine_manifest", "source": row.get("file", row.get("path", "Quarantined item")), "detail": row})

    try:
        from module2_investigator.logger import read_log
        entries = read_log()
    except Exception:
        entries = []
    log_rows = [entry for entry in entries if isinstance(entry, dict)]
    for index, entry in enumerate(log_rows[-4:], start=1):
        data = entry.get("data", {})
        if not isinstance(data, dict):
            data = {}
        safe_data = {key: data[key] for key in ("file", "folder", "file_count", "action_count", "blocked_count", "reason", "status", "destination") if key in data}
        citations.append({"id": f"L{index}", "type": "audit_log", "source": entry.get("timestamp", "timestamp unavailable"), "event": entry.get("event", "event"), "detail": safe_data})
    return citations[:14]


def _copilot_remediation(citations: list[dict[str, Any]]) -> list[str]:
    ids = {str(row.get("mitre_id", "")) for row in citations}
    steps = []
    if "AML.T0051" in ids:
        steps.append("Treat prompt-like instructions in the file as untrusted data; isolate the file and do not execute or follow its embedded directions.")
    if "T1552" in ids:
        steps.append("Rotate any exposed credentials or tokens, invalidate active sessions, and remove secrets from the source and downstream copies.")
    if "T1059" in ids:
        steps.append("Keep the script quarantined; inspect the cited lines in an isolated environment before any execution.")
    if "T1041" in ids:
        steps.append("Review outbound network access and endpoint logs, block unauthorized destinations, and rotate credentials that may have left the host.")
    if "T1005" in ids:
        steps.append("Limit access to the sensitive data, redact unnecessary identifiers, and confirm the file is stored only in an approved location.")
    if not steps:
        steps.append("Review the cited scan findings and chain-integrity status; no automated file movement or deletion is performed by the Copilot.")
    return steps


def _copilot_model_answer(message: str, citations: list[dict[str, Any]]) -> str | None:
    if not os.getenv("GROQ_API_KEY") or not citations:
        return None
    try:
        from langchain_groq import ChatGroq
        from langchain_core.messages import HumanMessage, SystemMessage

        llm = ChatGroq(model="openai/gpt-oss-120b", api_key=os.getenv("GROQ_API_KEY"), temperature=0)
        context = json.dumps(citations, ensure_ascii=False, default=str)[:18000]
        result = llm.invoke([
            SystemMessage(content=("You are GuardianTrace's evidence-grounded forensic copilot. "
                "Use only the supplied scan, manifest, and audit evidence. Do not infer facts not present. "
                "Cite supporting records using their exact bracketed IDs, e.g. [F1], [Q1], [L1]. "
                "If evidence is insufficient, say so. Do not claim an attack is confirmed from a heuristic alone.")),
            HumanMessage(content=f"Question: {message}\n\nGrounded evidence JSON:\n{context}"),
        ])
        text = result.content if isinstance(result.content, str) else str(result.content)
        return text.strip()[:6000] or None
    except Exception:
        return None


@app.post("/api/copilot/chat")
def copilot_chat(request: CopilotRequest) -> dict[str, Any]:
    citations = _copilot_citations(request.message)
    chain = _verify_audit_chain()
    if citations:
        lead = citations[:3]
        answer = "Grounded in the latest GuardianTrace scan and local forensic records: " + "; ".join(
            f"[{row['id']}] {row.get('source', 'record')} — {row.get('critic_reasoning', row.get('event', row.get('detail', 'recorded evidence')))}"
            for row in lead
        )
    else:
        answer = "There are no completed scan results or forensic records available to cite yet. Run a scan, then ask again."
    model_answer = _copilot_model_answer(request.message, citations)
    if model_answer:
        answer = model_answer
        cited_ids = {row["id"] for row in citations}
        if not any(f"[{identifier}]" in answer for identifier in cited_ids):
            answer += "\n\nSupporting records: " + ", ".join(f"[{identifier}]" for identifier in list(cited_ids)[:4])
    return {
        "answer": answer,
        "citations": citations,
        "remediation_steps": _copilot_remediation(citations),
        "chain_integrity": chain,
        "scan_id": (_latest_completed_job() or {}).get("scan_id"),
        "generated_by": "configured_groq" if model_answer else "grounded_local_retrieval",
    }


@app.get("/api/scan/{scan_id}")
def scan_status(scan_id: str) -> dict[str, Any]:
    job = _get_job(scan_id)
    try:
        from module1_organizer import self_healing

        job["self_healing"] = self_healing.get_self_healing_status()
    except Exception:
        pass
    return jsonable_encoder(job)


@app.post("/api/execute", status_code=202)
def execute_scan(request: ExecuteRequest, background_tasks: BackgroundTasks) -> dict[str, str]:
    job = _get_job(request.scan_id)
    if job.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Only a completed scan can be approved and executed")
    _set_job(request.scan_id, status="queued_execution", message="Approved execution queued")
    background_tasks.add_task(_run_execute, request.scan_id)
    return {"scan_id": request.scan_id, "status": "queued_execution", "message": "Execution queued"}


@app.get("/api/correlate")
def correlate_threats(scan_id: str | None = None) -> dict[str, Any]:
    """Correlate entities and risk across files in the latest completed scan."""
    job: dict[str, Any] | None
    if scan_id:
        job = _get_job(scan_id)
    else:
        job = _latest_completed_job()
    if job is None:
        raise HTTPException(status_code=409, detail="Complete a scan before correlating threats")
    if job.get("status") not in ("completed", "executed"):
        raise HTTPException(status_code=409, detail="Scan must complete before threats can be correlated")
    state = job.get("state")
    if not isinstance(state, dict):
        raise HTTPException(status_code=409, detail="Scan state is not available for correlation")
    try:
        from module2_investigator.correlator import correlate_scan

        return jsonable_encoder(correlate_scan(state, scan_id=job.get("scan_id") or scan_id))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Threat correlation unavailable: {exc}") from exc


@app.get("/api/vault")
def vault() -> dict[str, Any]:
    confidential = []
    if VAULT.is_dir():
        for path in VAULT.rglob("*"):
            if path.is_file():
                confidential.append({"file": str(path.relative_to(ROOT)), "category": "CONFIDENTIAL"})
    return {"quarantined": _manifest_rows(), "confidential": confidential}


@app.get("/api/audit/verify")
def audit_verify() -> dict[str, Any]:
    """Independently re-read and verify the SHA-256 hash chain from disk."""
    try:
        from verify_chain import verify_chain

        return jsonable_encoder(verify_chain())
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Chain verification failed: {exc}") from exc


@app.get("/api/self-healing/status")
def self_healing_status() -> dict[str, Any]:
    try:
        from module1_organizer import self_healing

        return jsonable_encoder(self_healing.get_self_healing_status())
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Self-healing status unavailable: {exc}") from exc


@app.get("/api/self-healing/incidents/{incident_id}/pdf")
def self_healing_incident_report(incident_id: str) -> FileResponse:
    try:
        from module1_organizer import self_healing

        path = self_healing.get_incident_report_path(incident_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Incident report unavailable: {exc}") from exc
    if path is None:
        raise HTTPException(status_code=404, detail="Incident report PDF not found")
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.get("/api/logs")
def logs() -> dict[str, Any]:
    try:
        from module2_investigator.logger import read_log

        entries = read_log()
        entries = entries if isinstance(entries, list) else []
        chain = _verify_audit_chain()
        return {"entries": entries, "integrity_valid": _chain_status(entries, chain), "chain_integrity": chain}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def _latest_disk_report() -> Path | None:
    try:
        candidates = [path for path in REPORTS.glob("investigation_report*.pdf") if path.is_file()]
    except OSError:
        return None
    if not candidates:
        return None
    try:
        return max(candidates, key=lambda path: (path.stat().st_mtime_ns, path.name)).resolve()
    except OSError:
        return None


@app.post("/api/investigate")
def run_investigation(request: InvestigationRequest) -> dict[str, Any]:
    global _latest_report
    try:
        investigate, read_log, _, generate_report = _backend_investigator()
        result = investigate(request.description)
        if isinstance(result, dict) and result.get("mode") == "offline_fallback":
            offline = True
        elif isinstance(result, dict) and "error" in result:
            detail = str(result.get("error") or "Investigation failed")
            raise HTTPException(status_code=503, detail=f"Investigation failed: {detail}")
        else:
            offline = False
        entries = read_log()
        chain = _verify_audit_chain()
        report_path = generate_report(result, entries if isinstance(entries, list) else [])
        path = Path(report_path).expanduser()
        if not path.is_absolute():
            path = ROOT / path
        path = path.resolve()
        with _report_lock:
            _latest_report = path
        return jsonable_encoder({
            "result": result,
            "events": entries if isinstance(entries, list) else [],
            "integrity_valid": _chain_status(entries if isinstance(entries, list) else [], chain),
            "chain_integrity": chain,
            "report_url": "/api/report/pdf",
            "mode": "offline_fallback" if offline else None,
        })
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/report/pdf")
def download_report() -> FileResponse:
    global _latest_report
    with _report_lock:
        path = _latest_report
        if path is None or not path.is_file():
            path = _latest_disk_report()
            _latest_report = path
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail="No forensic PDF report is available; run an investigation first")
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.post("/api/logs/clear")
def clear_audit_log() -> dict[str, str]:
    try:
        from module2_investigator.logger import clear_log

        clear_log()
        return {"status": "ok", "message": "Audit log cleared"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
