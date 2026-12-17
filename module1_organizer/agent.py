from langgraph.graph import StateGraph, END
from typing import TypedDict, List
from module1_organizer.file_reader import read_file
from module1_organizer.llm_classifier import classify_file
from module1_organizer.security_debate import run_three_agent_debate
from module1_organizer.rule_checker import validate_plan, set_sandbox, compute_sha256, verify_delete_hash
from module1_organizer.knowledge_base import build_kb, query_kb, collection
from module2_investigator.logger import log_event
import os, shutil, glob, json
from datetime import datetime, timezone
from pathlib import Path

class OrganizerState(TypedDict):
    folder_path: str
    files: List[str]
    file_data: List[dict]
    plan: List[dict]
    approved: bool
    results: List[dict]

APP_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = APP_ROOT / '_QUARANTINE' / 'quarantine_manifest.json'
KbInitialized = False

_kb_ready = False

def _ensure_kb():
    global _kb_ready
    if not _kb_ready:
        try:
            if collection.count() == 0:
                build_kb()
        except Exception:
            pass
        _kb_ready = True

_SCAN_EXTS = ['*.pdf','*.docx','*.txt','*.env','*.jpg','*.jpeg','*.png','*.xlsx','*.zip','*.py','*.js','*.ts','*.tsx','*.jsx','*.ps1','*.bat','*.cmd','*.sh','*.bash','*.html','*.htm','*.css','*.scss','*.sql','*.md','*.csv','*.tsv','*.json','*.yaml','*.yml','*.log','*.xml','*.toml','*.ini','*.conf',    '*.java','*.c','*.h','*.cpp','*.go','*.rs','*.rb','*.php','*.rtf']

def scan_node(state: OrganizerState) -> OrganizerState:
    folder = state['folder_path']
    set_sandbox(folder)
    all_files = []
    for ext in _SCAN_EXTS:
        for f in glob.glob(os.path.join(folder, '**', ext), recursive=True):
            if os.sep + 'Organized' + os.sep not in f:
                all_files.append(f)
    state['files'] = all_files
    log_event('scan_complete', {'folder': folder, 'file_count': len(all_files)})
    return state

def classify_node(state: OrganizerState) -> OrganizerState:
    _ensure_kb()
    results = []
    for f in state['files']:
        info = read_file(f)
        try:
            hint = query_kb(info['text'][:500])
        except Exception:
            hint = 'Other'
        log_event('retrieval', {'file': f, 'query': info['text'][:200], 'category': hint})
        cls = classify_file(info, rag_hint=hint)
        debate = run_three_agent_debate(info, {'category': cls['category'], 'destination_folder': os.path.join('Organized', cls['category']), 'reasoning': f"Classified as {cls['category']} using {cls.get('status', 'classifier')} semantic/file-type analysis."})
        log_event('file_classified', {'file': f, 'snippet': info['text'][:120], 'category': cls['category'], 'new_name': cls['filename'], 'rag_hint': hint})
        results.append({'original': f, 'category': cls['category'], 'new_name': cls['filename'], 'snippet': info['text'][:200], 'has_hidden_text': info.get('has_hidden_text', False), 'hidden_snippet': info.get('hidden_snippet', ''), **debate})
    state['file_data'] = results
    return state


def _quarantine_metadata(item: dict) -> dict:
    return {k: item.get(k) for k in ('mitre_id','ai_confidence','critic_reasoning','critic_verdict','risk_score','xai_evidence','debate_transcript','sensitive_data')}


def _record_quarantine_manifest(blocked_items: list[dict]) -> None:
    """Persist genuinely blocked findings so the quarantine vault reflects them."""
    try:
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        rows: list[dict] = []
        if MANIFEST.is_file():
            try:
                data = json.loads(MANIFEST.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    rows = [r for r in data if isinstance(r, dict)]
                elif isinstance(data, dict):
                    for key in ("files", "quarantined_files", "items", "manifest"):
                        cand = data.get(key)
                        if isinstance(cand, list):
                            rows = [r for r in cand if isinstance(r, dict)]
                            break
            except (OSError, json.JSONDecodeError):
                rows = []
        for item in blocked_items:
            src = item.get('source', '')
            rows.append({
                'file': Path(src).name if src else 'quarantined-item',
                'path': src,
                'sha256': compute_sha256(src) if src and os.path.exists(src) else None,
                'mitre_id': item.get('mitre_id', 'SAFE-00'),
                'risk_score': int(item.get('risk_score', 0) or 0),
                'verdict': item.get('critic_verdict', 'MALICIOUS'),
                'category': item.get('category', 'Other'),
                'reason': item.get('reason', 'Blocked by offline security review'),
                'quarantined_at': datetime.now(timezone.utc).isoformat(),
            })
        MANIFEST.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    except Exception:
        # Manifest persistence must never fail a scan.
        pass


def plan_node(state: OrganizerState) -> OrganizerState:
    plan = []
    base = state['folder_path']
    for item in state['file_data']:
        verdict = item.get('critic_verdict', 'SAFE')
        category = item['category']
        metadata = _quarantine_metadata(item)
        if verdict == 'MALICIOUS':
            dest_folder = os.path.join(base, 'Organized', category)
            dest_path = os.path.join(dest_folder, item['new_name'])
            plan.append({'source': item['original'], 'destination': dest_path, 'category': category, 'blocked': True, 'reason': f"Blocked by offline security review ({item.get('mitre_id','SAFE-00')}): {item.get('critic_reasoning','malicious finding')}", **metadata})
        elif verdict == 'SENSITIVE':
            dest_folder = str(APP_ROOT / 'Confidential_Vault' / category)
            dest_path = os.path.join(dest_folder, item['new_name'])
            plan.append({'source': item['original'], 'destination': dest_path, 'category': category, **metadata})
        else:
            dest_folder = os.path.join(base, 'Organized', category)
            dest_path = os.path.join(dest_folder, item['new_name'])
            plan.append({'source': item['original'], 'destination': dest_path, 'category': category, **metadata})
    validated = validate_plan([p for p in plan if not p.get('blocked')])
    blocked_items = [p for p in plan if p.get('blocked')]
    _record_quarantine_manifest(blocked_items)
    state['plan'] = blocked_items + validated
    log_event('plan_created', {'action_count': len(state['plan']), 'blocked_count': len(blocked_items)})
    return state

def execute_node(state: OrganizerState) -> OrganizerState:
    if not state.get('approved'):
        state['results'] = [{'status': 'skipped', 'reason': 'Awaiting human approval'}]
        log_event('execution_paused', {'reason': 'Awaiting human approval'})
        return state
    results = []
    for action in state['plan']:
        if action.get('blocked'):
            results.append({'file': action['source'], 'status': 'blocked', 'reason': action['reason'], **{k: action.get(k) for k in ('mitre_id','ai_confidence','critic_reasoning','critic_verdict','risk_score','xai_evidence','debate_transcript','sensitive_data')}})
            log_event('action_blocked', {'file': action['source'], 'reason': action['reason']})
            continue
        if action.get('action') == 'delete' or action.get('action_type') == 'delete':
            src = action['source']
            target = action.get('target_duplicate', '')
            src_hash = compute_sha256(src) if os.path.exists(src) else None
            tgt_hash = compute_sha256(target) if target and os.path.exists(target) else None
            if not verify_delete_hash(src, target):
                action['blocked'] = True
                action['reason'] = 'No deleting without SHA-256 hash match'
                results.append({'file': src, 'status': 'blocked', 'reason': action['reason']})
                log_event('delete_blocked', {
                    'file': src,
                    'target_duplicate': target,
                    'source_hash': src_hash,
                    'target_hash': tgt_hash,
                    'reason': 'No deleting without SHA-256 hash match'
                })
                continue
            os.remove(src)
            results.append({'file': src, 'status': 'deleted', 'destination': None})
            log_event('action_executed', {'file': src, 'status': 'deleted'})
            continue
        os.makedirs(os.path.dirname(action['destination']), exist_ok=True)
        shutil.move(action['source'], action['destination'])
        results.append({'file': action['source'], 'status': 'moved', 'destination': action['destination']})
        log_event('action_executed', {'file': action['source'], 'status': 'moved', 'destination': action['destination']})
    state['results'] = results
    return state

def build_organizer_graph():
    g = StateGraph(OrganizerState)
    g.add_node('scan', scan_node)
    g.add_node('classify', classify_node)
    g.add_node('create_plan', plan_node)
    g.add_node('execute', execute_node)
    g.set_entry_point('scan')
    g.add_edge('scan', 'classify')
    g.add_edge('classify', 'create_plan')
    g.add_edge('create_plan', 'execute')
    g.add_edge('execute', END)
    return g.compile()
