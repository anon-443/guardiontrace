import json
import os
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from module1_organizer.agent import build_organizer_graph
from module2_investigator.investigator import investigate
from module2_investigator.logger import read_log, clear_log
from module2_investigator.report_generator import generate_report

st.set_page_config(page_title="GuardianTrace | Security Dashboard", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
:root { color-scheme: light; }
html, body, [data-testid="stAppViewContainer"] { background:#F8FAFC; color:#0F172A; font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
[data-testid="stAppViewContainer"] { background:#F8FAFC; }
[data-testid="stHeader"] { background:rgba(248,250,252,.92); }
[data-testid="stMainBlockContainer"], .block-container { padding-top:2.2rem !important; padding-bottom:3rem !important; max-width:1480px; }
[data-testid="stSidebar"] { background:#FFFFFF; border-right:1px solid #E2E8F0; }
[data-testid="stSidebar"] * { color:#0F172A; }
h1,h2,h3,h4 { color:#0F172A !important; letter-spacing:-.025em; }
p,label,[data-testid="stMarkdownContainer"] { color:#475569; }
.eyebrow { color:#2563EB; font-size:.76rem; font-weight:750; letter-spacing:.12em; text-transform:uppercase; margin-bottom:.35rem; }
.subtle { color:#64748B; font-size:.95rem; }
.card { background:#FFFFFF; border:1px solid #E2E8F0; border-radius:16px; box-shadow:0 4px 14px rgba(15,23,42,.05); padding:18px 20px; margin:0 0 14px; }
.kpi-label { color:#64748B; font-size:.82rem; font-weight:650; min-height:2.25em; }
.kpi-value { color:#0F172A; font-size:2.1rem; line-height:1.1; font-weight:780; letter-spacing:-.04em; margin-top:.25rem; }
.kpi-note { color:#94A3B8; font-size:.76rem; margin-top:.35rem; }
.section-title { font-size:1.05rem; font-weight:740; color:#0F172A; margin:.2rem 0 .9rem; }
.pill { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-size:.76rem; font-weight:750; white-space:nowrap; }
.pill-safe { color:#047857; background:#ECFDF5; border:1px solid #A7F3D0; }
.pill-sensitive { color:#B45309; background:#FFFBEB; border:1px solid #FDE68A; }
.pill-danger { color:#B91C1C; background:#FEF2F2; border:1px solid #FECACA; }
.pill-neutral { color:#475569; background:#F1F5F9; border:1px solid #E2E8F0; }
.integrity { border-radius:14px; padding:16px 18px; font-weight:760; font-size:1rem; margin:10px 0 18px; }
.integrity-ok { color:#047857; background:#ECFDF5; border:1px solid #A7F3D0; }
.integrity-bad { color:#B91C1C; background:#FEF2F2; border:1px solid #FECACA; }
div.stButton > button, div[data-testid="stDownloadButton"] button { border-radius:10px; font-weight:700; min-height:2.65rem; border:1px solid #2563EB; background:#2563EB; color:#FFFFFF; box-shadow:0 2px 5px rgba(37,99,235,.16); transition:all .15s ease; }
div.stButton > button:hover, div[data-testid="stDownloadButton"] button:hover { background:#1D4ED8; border-color:#1D4ED8; color:#FFFFFF; transform:translateY(-1px); }
div[data-testid="stTabs"] button[role="tab"] { font-weight:700; color:#475569; padding:12px 18px; }
div[data-testid="stTabs"] button[aria-selected="true"] { color:#2563EB; }
[data-testid="stMetric"] { background:#FFFFFF; border:1px solid #E2E8F0; border-radius:16px; box-shadow:0 4px 14px rgba(15,23,42,.05); padding:16px 18px; min-height:126px; }
[data-testid="stMetricLabel"] { color:#64748B; font-size:.82rem; font-weight:650; }
[data-testid="stMetricValue"] { color:#0F172A; font-size:2.1rem; font-weight:780; }
.pipeline { display:flex; align-items:flex-start; justify-content:space-between; gap:8px; margin:18px 0 10px; }
.pipeline-step { flex:1; min-width:0; text-align:center; color:#94A3B8; font-size:.74rem; font-weight:650; }
.pipeline-dot { width:30px; height:30px; border-radius:50%; margin:0 auto 7px; display:flex; align-items:center; justify-content:center; background:#F1F5F9; border:1px solid #CBD5E1; color:#64748B; font-size:.8rem; }
.pipeline-step.done { color:#047857; }
.pipeline-step.done .pipeline-dot { color:#047857; background:#ECFDF5; border-color:#6EE7B7; }
.pipeline-step.active { color:#1D4ED8; }
.pipeline-step.active .pipeline-dot { color:#FFFFFF; background:#2563EB; border-color:#2563EB; animation:pulse 1.4s infinite; }
@keyframes pulse { 0%,100% { box-shadow:0 0 0 0 rgba(37,99,235,.23); } 50% { box-shadow:0 0 0 8px rgba(37,99,235,0); } }
.stProgress > div > div > div > div { background:#2563EB; }
</style>
""", unsafe_allow_html=True)

ICON_SHIELD = """<svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 20 6v5.7c0 4.7-3.2 7.9-8 9.3-4.8-1.4-8-4.6-8-9.3V6l8-3Z" stroke="#2563EB" stroke-width="1.8" stroke-linejoin="round"/><path d="m8.7 12.1 2.1 2.1 4.6-4.8" stroke="#059669" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"""


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def first_value(data: dict, keys: tuple[str, ...], default: Any = None) -> Any:
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value
    return default


def category_of(item: dict) -> str:
    return str(first_value(item, ("category", "classification", "sensitivity", "type"), "Unclassified")).upper()


def verdict_of(item: dict) -> str:
    raw = str(first_value(item, ("critic_verdict", "verdict", "security_verdict", "status"), "SAFE")).upper()
    if any(word in raw for word in ("MALICIOUS", "QUARANTIN", "BLOCK", "THREAT")):
        return "MALICIOUS"
    if any(word in raw for word in ("SENSITIVE", "CONFIDENTIAL")):
        return "SENSITIVE"
    return "SAFE"


def risk_of(item: dict) -> float:
    raw = first_value(item, ("risk_score", "risk", "score", "risk_percent"), 0)
    try:
        score = float(raw)
        if 0 <= score <= 1:
            score *= 100
        return max(0.0, min(100.0, score))
    except (TypeError, ValueError):
        return 0.0


def manifest_files() -> list[dict]:
    path = Path("_QUARANTINE/quarantine_manifest.json")
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            return [as_dict(row) for row in payload]
        if isinstance(payload, dict):
            rows = first_value(payload, ("files", "quarantined_files", "items", "manifest"), [])
            if isinstance(rows, dict):
                rows = list(rows.values())
            return [as_dict(row) for row in rows] if isinstance(rows, list) else []
    except (OSError, json.JSONDecodeError):
        return []
    return []


def vault_files() -> list[dict]:
    root = Path("Confidential_Vault")
    return [{"file": str(path), "category": "CONFIDENTIAL"} for path in root.rglob("*") if path.is_file()] if root.is_dir() else []


def svg_ring(progress: int, status: str) -> str:
    progress = max(0, min(100, int(progress)))
    circumference = 2 * 3.14159265 * 48
    dash = circumference * progress / 100
    return f"""<div style="display:flex;align-items:center;gap:18px;background:#fff;border:1px solid #E2E8F0;border-radius:16px;padding:18px 20px;box-shadow:0 4px 14px rgba(15,23,42,.05)"><svg width="116" height="116" viewBox="0 0 116 116" role="img" aria-label="Scan progress {progress} percent"><circle cx="58" cy="58" r="48" fill="none" stroke="#E2E8F0" stroke-width="9"/><circle cx="58" cy="58" r="48" fill="none" stroke="#2563EB" stroke-width="9" stroke-linecap="round" stroke-dasharray="{dash} {circumference}" transform="rotate(-90 58 58)" style="transition:stroke-dasharray .75s ease"/><text x="58" y="56" text-anchor="middle" font-size="23" font-weight="750" fill="#0F172A">{progress}%</text><text x="58" y="74" text-anchor="middle" font-size="9" font-weight="700" fill="#64748B">COMPLETE</text></svg><div><div style="font-size:.76rem;color:#64748B;font-weight:750;letter-spacing:.08em;text-transform:uppercase">Scan status</div><div style="font-size:1.13rem;color:#0F172A;font-weight:750;margin-top:4px">{status}</div><div style="font-size:.84rem;color:#64748B;margin-top:5px">Organizer and security review</div></div></div>"""


def pipeline_html(completed: bool) -> str:
    labels = ["Deep Scan", "RAG Retrieval", "Organizer AI", "Security Critic", "Guard & Quarantine"]
    parts = []
    for index, label in enumerate(labels):
        state = "done" if completed else ("active" if index == 0 else "")
        marker = "✓" if state == "done" else str(index + 1)
        parts.append(f'<div class="pipeline-step {state}"><div class="pipeline-dot">{marker}</div>{label}</div>')
    return '<div class="pipeline">' + "".join(parts) + "</div>"


def render_audit(actions: list[dict]) -> None:
    if not actions:
        st.info("No file actions are available yet. Run a folder scan to create an audit.")
        return
    rows = []
    for action in actions:
        tags = first_value(action, ("sensitive_data", "sensitive_tags", "tags", "detected_entities"), [])
        if not isinstance(tags, list):
            tags = [str(tags)] if tags else []
        rows.append({
            "File": str(first_value(action, ("source", "file", "path", "filename"), "Unknown file")),
            "Category": category_of(action).title(),
            "Destination": str(first_value(action, ("destination", "target", "destination_path"), "—")),
            "Risk": risk_of(action),
            "Verdict": "MALICIOUS" if action.get("blocked") else verdict_of(action),
            "MITRE ATLAS": str(first_value(action, ("mitre_id", "mitre_atlas", "mitre", "technique_id"), "—")),
            "Sensitive Data": ", ".join(map(str, tags)) if tags else "—",
        })
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True, column_config={
        "Risk": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d%%"),
        "File": st.column_config.TextColumn("File", width="large"),
        "Destination": st.column_config.TextColumn("Destination", width="large"),
    })


def event_timeline(entries: Any) -> None:
    if isinstance(entries, list) and entries:
        for entry in entries:
            data = as_dict(entry)
            timestamp = first_value(data, ("timestamp", "time", "created_at", "date"), "Event")
            event = first_value(data, ("event", "action", "message", "type", "description"), str(entry))
            st.markdown(f'<div class="card" style="padding:13px 17px"><div style="font-size:.77rem;color:#64748B">{timestamp}</div><div style="color:#0F172A;font-weight:650;margin-top:3px">{event}</div></div>', unsafe_allow_html=True)
    else:
        st.info("No structured event entries are currently available.")


with st.sidebar:
    st.markdown(f'<div style="display:flex;align-items:center;gap:10px;margin:.2rem 0 1.4rem">{ICON_SHIELD}<span style="font-size:1.13rem;font-weight:780;color:#0F172A">GuardianTrace</span></div>', unsafe_allow_html=True)
    st.markdown("**Security operations**")
    st.caption("AI-assisted file organization and evidence-grounded forensics.")
    st.markdown("---")
    st.markdown('<span class="pill pill-safe">● Systems ready</span>', unsafe_allow_html=True)
    st.caption("Organizer · Investigator · Audit trail")

st.markdown('<div class="eyebrow">SECURITY OPERATIONS CENTER</div>', unsafe_allow_html=True)
st.title("GuardianTrace")
st.markdown('<div class="subtle">AI file organization, threat review, and evidence-grounded digital forensics.</div>', unsafe_allow_html=True)
st.write("")

state = as_dict(st.session_state.get("state", {}))
actions = state.get("plan", [])
actions = actions if isinstance(actions, list) else []
results = state.get("results", [])
results = results if isinstance(results, list) else []
quarantined = manifest_files()
confidential = vault_files()
total_scanned = len(state.get("files", []) or []) or len(actions) or len(results)
safe_count = sum(1 for item in actions if not as_dict(item).get("blocked") and verdict_of(as_dict(item)) == "SAFE")
avg_risk = round(sum(risk_of(as_dict(item)) for item in actions) / len(actions)) if actions else 0

kpi_cols = st.columns(5)
kpis = [
    ("Total Scanned", total_scanned, "Files reviewed in latest scan"),
    ("Safe Organized", safe_count, "Approved for safe placement"),
    ("Confidential Vault", len(confidential), "Protected vault files"),
    ("Quarantined Threats", len(quarantined) + sum(1 for item in actions if as_dict(item).get("blocked")), "Isolated or blocked items"),
    ("Avg Risk Score", f"{avg_risk}%", "Across latest audit actions"),
]
for col, (label, value, note) in zip(kpi_cols, kpis):
    with col:
        st.markdown(f'<div class="card" style="min-height:128px;margin-bottom:14px"><div class="kpi-label">{label}</div><div class="kpi-value">{value}</div><div class="kpi-note">{note}</div></div>', unsafe_allow_html=True)

organizer_tab, vault_tab, forensics_tab = st.tabs(["Live Organizer & Security Audit", "Quarantine Vault & Confidential Files", "Digital Forensics Investigator"])

with organizer_tab:
    left, right = st.columns([1.05, 1.45], gap="large")
    with left:
        st.markdown('<div class="section-title">Scan a folder</div>', unsafe_allow_html=True)
        folder = st.text_input("Folder path", value="data/live_demo", label_visibility="collapsed", placeholder="data/live_demo")
        if st.button("Scan Folder", type="primary", use_container_width=True, disabled=not folder.strip()):
            try:
                with st.spinner("Scanning files and preparing the security audit…"):
                    graph = build_organizer_graph()
                    new_state = graph.invoke({"folder_path": folder.strip(), "files": [], "file_data": [], "plan": [], "approved": False, "results": []})
                st.session_state["state"] = new_state
                st.session_state["scan_complete"] = True
                st.success("Folder scan and audit preparation completed.")
                st.rerun()
            except Exception as exc:
                st.error(f"Scan failed: {exc}")
        current_state = as_dict(st.session_state.get("state", {}))
        has_scan = bool(current_state)
        scan_done = bool(st.session_state.get("scan_complete", False)) and has_scan
        st.markdown(svg_ring(100 if scan_done else 0, "Audit prepared" if scan_done else "Ready to scan"), unsafe_allow_html=True)
        st.markdown(pipeline_html(scan_done), unsafe_allow_html=True)
        st.caption("The backend exposes a completed graph result, not incremental stage events; progress reflects the returned scan state.")
        if has_scan:
            st.markdown('<div class="section-title" style="margin-top:1.2rem">Execution approval</div>', unsafe_allow_html=True)
            if st.button("Approve & Execute", type="primary", use_container_width=True):
                try:
                    current_state["approved"] = True
                    graph = build_organizer_graph()
                    with st.spinner("Executing approved organization plan…"):
                        final = graph.invoke(current_state)
                    st.session_state["state"] = final
                    st.session_state["scan_complete"] = True
                    st.success(f"Execution complete — {len(final.get('results', []))} file(s) processed.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Execution failed: {exc}")
    with right:
        st.markdown('<div class="section-title">Security audit</div>', unsafe_allow_html=True)
        latest_state = as_dict(st.session_state.get("state", {}))
        latest_actions = latest_state.get("plan", [])
        render_audit([as_dict(row) for row in latest_actions] if isinstance(latest_actions, list) else [])
        if isinstance(latest_actions, list) and latest_actions:
            categories = {}
            for action in latest_actions:
                label = category_of(as_dict(action)).title()
                categories[label] = categories.get(label, 0) + 1
            chart_df = pd.DataFrame({"Category": list(categories), "Files": list(categories.values())}).set_index("Category")
            st.markdown('<div class="section-title" style="margin-top:1.2rem">Category distribution</div>', unsafe_allow_html=True)
            st.bar_chart(chart_df, color="#2563EB", height=190)

with vault_tab:
    st.markdown("### Quarantine & confidential storage")
    q_col, v_col = st.columns(2, gap="large")
    with q_col:
        st.markdown('<div class="section-title">Quarantine vault</div>', unsafe_allow_html=True)
        st.caption("Manifest source: `_QUARANTINE/quarantine_manifest.json`")
        if not quarantined:
            st.info("No quarantine manifest entries found.")
        for item in quarantined:
            name = first_value(item, ("file", "filename", "path", "source"), "Quarantined file")
            digest = first_value(item, ("sha256", "hash", "sha_256"), "Not recorded")
            mitre = first_value(item, ("mitre_id", "mitre_atlas", "mitre", "technique_id"), "—")
            st.markdown(f'<div class="card"><div style="font-weight:750;color:#0F172A">{name}</div><div style="margin:.55rem 0"><span class="pill pill-danger">QUARANTINED</span> <span class="pill pill-neutral">{mitre}</span></div><div style="font-size:.8rem;color:#64748B;word-break:break-all">SHA-256 · {digest}</div><div style="font-size:.83rem;color:#475569;margin-top:.5rem">Risk score · <b>{risk_of(item):.0f}%</b></div></div>', unsafe_allow_html=True)
    with v_col:
        st.markdown('<div class="section-title">Confidential files</div>', unsafe_allow_html=True)
        st.caption("Files currently present in `Confidential_Vault`")
        if not confidential:
            st.info("No files found in the confidential vault.")
        for item in confidential:
            st.markdown(f'<div class="card"><div style="font-weight:750;color:#0F172A;word-break:break-all">{item["file"]}</div><div style="margin-top:.55rem"><span class="pill pill-sensitive">CONFIDENTIAL</span></div></div>', unsafe_allow_html=True)

with forensics_tab:
    st.markdown("### Digital Forensics Investigator")
    description = st.text_input("Describe suspicious activity (optional)", placeholder="Leave blank for automatic detection")
    if st.button("Run Forensic Investigation", type="primary"):
        try:
            with st.spinner("Running evidence-grounded forensic investigation…"):
                result = investigate(description)
                log_entries = read_log()
                report_path = generate_report(result, log_entries)
            st.session_state["forensic_result"] = result
            st.session_state["forensic_log"] = log_entries
            st.session_state["forensic_report"] = report_path
        except Exception as exc:
            st.error(f"Investigation failed: {exc}")
    result = st.session_state.get("forensic_result")
    log_entries = st.session_state.get("forensic_log")
    if result is not None:
        evidence = {"result": result, "log": log_entries}
        def find_integrity(value: Any) -> bool | None:
            if isinstance(value, dict):
                for key in ("chain_valid", "hash_chain_valid", "integrity_verified", "verified"):
                    if key in value and isinstance(value[key], bool):
                        return value[key]
                for key in ("integrity", "hash_chain_integrity", "chain_integrity", "verification"):
                    if key in value:
                        field = value[key]
                        if isinstance(field, bool):
                            return field
                        if isinstance(field, str):
                            text = field.lower()
                            if any(word in text for word in ("tamper", "invalid", "failed", "broken")):
                                return False
                            if any(word in text for word in ("verified", "intact", "valid")):
                                return True
                        found = find_integrity(field)
                        if found is not None:
                            return found
                for field in value.values():
                    found = find_integrity(field)
                    if found is not None:
                        return found
            elif isinstance(value, list):
                for field in value:
                    found = find_integrity(field)
                    if found is not None:
                        return found
            elif isinstance(value, str):
                text = value.lower()
                if "tampering detected" in text or "integrity failed" in text:
                    return False
            return None
        integrity_verified = find_integrity(evidence)
        if integrity_verified is True:
            st.markdown('<div class="integrity integrity-ok">✓ HASH-CHAIN INTEGRITY · VERIFIED — INTACT</div>', unsafe_allow_html=True)
        elif integrity_verified is False:
            st.markdown('<div class="integrity integrity-bad">! HASH-CHAIN INTEGRITY · TAMPERING DETECTED</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="integrity" style="color:#92400E;background:#FFFBEB;border:1px solid #FDE68A">? HASH-CHAIN INTEGRITY · STATUS NOT PROVIDED BY INVESTIGATION RESULT</div>', unsafe_allow_html=True)
        st.markdown('<div class="section-title">Forensic event timeline</div>', unsafe_allow_html=True)
        event_timeline(log_entries)
        with st.expander("Investigation result details"):
            st.json(result)
        report_path = st.session_state.get("forensic_report")
        if report_path and os.path.isfile(str(report_path)):
            with open(report_path, "rb") as report_file:
                st.download_button("Download Forensic PDF Report", report_file, file_name=Path(report_path).name, mime="application/pdf")
        else:
            st.caption(f"Report generator returned: {report_path or 'No report file path'}")
    else:
        st.markdown('<div class="integrity integrity-ok">○ HASH-CHAIN INTEGRITY · Awaiting forensic investigation</div>', unsafe_allow_html=True)
        try:
            event_timeline(read_log())
        except Exception:
            st.info("No forensic events are currently recorded.")
    with st.expander("Forensic log controls"):
        st.caption("Clear the investigation log only when you intend to remove its local event history.")
        if st.button("Clear Forensic Log"):
            try:
                clear_log()
                st.session_state.pop("forensic_log", None)
                st.success("Forensic log cleared.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not clear the log: {exc}")
