from __future__ import annotations

import copy
import io
import json
import os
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


def _run_scan(scan_id: str, folder_path: str) -> None:
    _set_job(scan_id, status="running", progress=2, stage_index=0, stage=PIPELINE_STAGES[0], message="Preparing scan…")
    initial_state = {
        "folder_path": folder_path,
        "files": [],
        "file_data": [],
        "plan": [],
        "approved": False,
        "results": [],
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


@app.get("/api/scan/{scan_id}")
def scan_status(scan_id: str) -> dict[str, Any]:
    return jsonable_encoder(_get_job(scan_id))


@app.post("/api/execute", status_code=202)
def execute_scan(request: ExecuteRequest, background_tasks: BackgroundTasks) -> dict[str, str]:
    job = _get_job(request.scan_id)
    if job.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Only a completed scan can be approved and executed")
    _set_job(request.scan_id, status="queued_execution", message="Approved execution queued")
    background_tasks.add_task(_run_execute, request.scan_id)
    return {"scan_id": request.scan_id, "status": "queued_execution", "message": "Execution queued"}


@app.get("/api/vault")
def vault() -> dict[str, Any]:
    confidential = []
    if VAULT.is_dir():
        for path in VAULT.rglob("*"):
            if path.is_file():
                confidential.append({"file": str(path.relative_to(ROOT)), "category": "CONFIDENTIAL"})
    return {"quarantined": _manifest_rows(), "confidential": confidential}


@app.get("/api/logs")
def logs() -> dict[str, Any]:
    try:
        _, read_log, _, _ = _backend_investigator()
        entries = read_log()
        return {"entries": entries if isinstance(entries, list) else [], "integrity_valid": _integrity_status(entries)}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/investigate")
def run_investigation(request: InvestigationRequest) -> dict[str, Any]:
    global _latest_report
    try:
        investigate, read_log, _, generate_report = _backend_investigator()
        result = investigate(request.description)
        entries = read_log()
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
            "integrity_valid": _integrity_status({"result": result, "events": entries}),
            "report_url": "/api/report/pdf",
        })
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/report/pdf")
def download_report() -> FileResponse:
    with _report_lock:
        path = _latest_report
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail="No forensic PDF report is available; run an investigation first")
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.post("/api/logs/clear")
def clear_audit_log() -> dict[str, str]:
    try:
        _, _, clear_log, _ = _backend_investigator()
        clear_log()
        return {"status": "ok", "message": "Audit log cleared"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
