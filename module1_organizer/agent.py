from langgraph.graph import StateGraph, END
from typing import TypedDict, List
from module1_organizer.file_reader import read_file
from module1_organizer.llm_classifier import classify_file
from module1_organizer.security_debate import run_three_agent_debate
from module1_organizer.injection_detector import MITRE_ID as INJECTION_MITRE_ID, compact_result, scan_text_chunks
from module1_organizer.rule_checker import validate_plan, set_sandbox, compute_sha256, verify_delete_hash
from module1_organizer.knowledge_base import build_kb, query_kb, collection, clear_source_chunks, index_content_chunks
from module1_organizer import self_healing
from module2_investigator.logger import log_event
import os, shutil, glob, json
from datetime import datetime, timezone
from pathlib import Path

class OrganizerState(TypedDict):
    folder_path: str
    files: List[str]
    firewall: List[dict]
    file_data: List[dict]
    plan: List[dict]
    approved: bool
    results: List[dict]
    auto_quarantined: List[dict]
    classification_complete: bool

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
    suffixes = tuple(ext[1:].lower() for ext in _SCAN_EXTS)
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = [name for name in dirnames if not name.startswith('.')]
        for filename in filenames:
            if not filename.startswith('.') or not filename.lower().endswith(suffixes):
                continue
            f = os.path.join(dirpath, filename)
            if os.sep + 'Organized' + os.sep not in f:
                all_files.append(f)
    all_files = sorted(set(all_files))
    state['files'] = all_files
    log_event('scan_complete', {'folder': folder, 'file_count': len(all_files)})
    return state

def injection_detector_node(state: OrganizerState) -> OrganizerState:
    results = []
    file_data = []
    auto_quarantined = list(state.get('auto_quarantined', []) if isinstance(state.get('auto_quarantined'), list) else [])
    apply_response = not bool(state.get('approved'))
    _ensure_kb()
    for f in state.get('files', []):
        scrutiny = self_healing.get_heightened_settings()
        heightened = bool(scrutiny.get('active')) and apply_response
        threshold = (
            scrutiny.get('effective_embedding_threshold')
            if heightened
            else None
        )
        info = read_file(f)
        scan = scan_text_chunks(
            info.get('text', ''),
            source=f,
            include_text=True,
            embedding_threshold=threshold,
            heightened=heightened,
        )
        try:
            clear_source_chunks(f)
            indexed = index_content_chunks(scan.get('chunks', []))
            scan['indexed_count'] = indexed
        except Exception:
            scan['indexed_count'] = 0
        compact = compact_result(scan)
        compact['file'] = f
        compact['filename'] = Path(f).name
        compact['heightened_scrutiny'] = heightened
        results.append(compact)
        log_event('injection_firewall', {
            'file': f,
            'verdict': compact.get('verdict'),
            'mitre_id': INJECTION_MITRE_ID,
            'blocked_count': compact.get('blocked_count', 0),
            'suspicious_count': compact.get('suspicious_count', 0),
            'indexed_count': compact.get('indexed_count', 0),
            'evidence_lines': [item.get('line_number') for item in compact.get('evidence', [])][:20],
            'heightened_scrutiny': heightened,
            'embedding_threshold': compact.get('embedding_threshold'),
            'regex_mode': compact.get('regex_mode'),
        })
        triggered = None
        if apply_response and str(compact.get('verdict', '')).upper() == 'UNTRUSTED':
            evidence = compact.get('evidence', []) if isinstance(compact.get('evidence'), list) else []
            untrusted_lines = sorted({
                item.get('line_number')
                for item in evidence
                if isinstance(item, dict)
                and str(item.get('label', '')).upper() == 'UNTRUSTED'
                and item.get('line_number') is not None
            })
            patterns = sorted({
                str(item.get('pattern'))
                for item in evidence
                if isinstance(item, dict)
                and str(item.get('label', '')).upper() == 'UNTRUSTED'
                and item.get('pattern')
            })
            mitre = compact.get('mitre_id') or INJECTION_MITRE_ID
            reason = (
                f"Blocked by injection detector ({mitre}) at line(s) {untrusted_lines or ['?']}: "
                f"untrusted prompt-injection content"
                + (f" matching {', '.join(patterns[:5])}" if patterns else "")
            )
            triggered = self_healing.trigger_auto_quarantine(
                f,
                detection_source='injection_detector',
                reason=reason,
                mitre_id=mitre,
                verdict='UNTRUSTED',
                evidence=evidence,
                filename=Path(f).name,
            )

        try:
            hint = query_kb(info['text'][:500])
        except Exception:
            hint = 'Other'
        log_event('retrieval', {'file': f, 'query': info['text'][:200], 'category': hint})
        cls = classify_file(info, rag_hint=hint)
        debate = run_three_agent_debate(info, {
            'category': cls['category'],
            'destination_folder': os.path.join('Organized', cls['category']),
            'reasoning': (
                f"Classified as {cls['category']} using {cls.get('status', 'classifier')} "
                "semantic/file-type analysis."
            ),
        })
        log_event('file_classified', {
            'file': f,
            'snippet': info['text'][:120],
            'category': cls['category'],
            'new_name': cls['filename'],
            'rag_hint': hint,
        })
        if (
            apply_response
            and not triggered
            and str(debate.get('critic_verdict', '')).upper() == 'MALICIOUS'
        ):
            reason = (
                f"Blocked by offline security review ({debate.get('mitre_id', 'SAFE-00')}): "
                f"{debate.get('critic_reasoning', 'malicious finding')}"
            )
            triggered = self_healing.trigger_auto_quarantine(
                f,
                detection_source='security_critic',
                reason=reason,
                mitre_id=debate.get('mitre_id') or compact.get('mitre_id'),
                verdict='MALICIOUS',
                risk_score=debate.get('risk_score'),
                category=cls['category'],
                evidence=debate.get('xai_evidence', []),
                filename=Path(f).name,
            )
        if triggered:
            auto_quarantined.append(triggered)
        elif heightened:
            self_healing.consume_heightened_scrutiny(f)
        file_data.append({
            'original': f,
            'category': cls['category'],
            'new_name': cls['filename'],
            'snippet': info['text'][:200],
            'has_hidden_text': info.get('has_hidden_text', False),
            'hidden_snippet': info.get('hidden_snippet', ''),
            'firewall': compact,
            **debate,
        })
    state['firewall'] = results
    state['file_data'] = file_data
    state['auto_quarantined'] = auto_quarantined
    state['classification_complete'] = True
    return state


def classify_node(state: OrganizerState) -> OrganizerState:
    if state.get('classification_complete') and isinstance(state.get('file_data'), list):
        return state
    _ensure_kb()
    firewall_by_file = {
        row.get('file'): row
        for row in state.get('firewall', [])
        if isinstance(row, dict)
    }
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
        results.append({'original': f, 'category': cls['category'], 'new_name': cls['filename'], 'snippet': info['text'][:200], 'has_hidden_text': info.get('has_hidden_text', False), 'hidden_snippet': info.get('hidden_snippet', ''), 'firewall': firewall_by_file.get(f, {}), **debate})
    state['file_data'] = results
    state['classification_complete'] = True
    return state


def _quarantine_metadata(item: dict) -> dict:
    return {k: item.get(k) for k in ('mitre_id','ai_confidence','critic_reasoning','critic_verdict','risk_score','xai_evidence','debate_transcript','sensitive_data','firewall')}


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
        auto_rows = {
            row.get('path'): index
            for index, row in enumerate(rows)
            if row.get('auto_quarantined') and row.get('path')
        }
        for item in blocked_items:
            src = item.get('source', '')
            firewall = item.get('firewall') if isinstance(item.get('firewall'), dict) else {}
            firewall_blocked = str(firewall.get('verdict', '')).upper() == 'UNTRUSTED'
            verdict_value = item.get('critic_verdict')
            if firewall_blocked and (not verdict_value or verdict_value == 'SAFE'):
                verdict_value = 'MALICIOUS'
            metadata = {
                'mitre_id': item.get('mitre_id') or firewall.get('mitre_id') or 'SAFE-00',
                'risk_score': int(item.get('risk_score', 0) or 0),
                'verdict': verdict_value or 'MALICIOUS',
                'category': item.get('category', 'Other'),
                'reason': item.get('reason', 'Blocked by offline security review'),
            }
            if src in auto_rows:
                rows[auto_rows[src]].update(metadata)
                continue
            rows.append({
                'file': Path(src).name if src else 'quarantined-item',
                'path': src,
                'sha256': compute_sha256(src) if src and os.path.exists(src) else None,
                'quarantined_at': datetime.now(timezone.utc).isoformat(),
                **metadata,
            })
        MANIFEST.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    except Exception:
        # Manifest persistence must never fail a scan.
        pass


def plan_node(state: OrganizerState) -> OrganizerState:
    plan = []
    base = state['folder_path']
    apply_response = not bool(state.get('approved'))
    auto_quarantined = list(state.get('auto_quarantined', []) if isinstance(state.get('auto_quarantined'), list) else [])
    auto_sources = {
        row.get('original_path')
        for row in auto_quarantined
        if isinstance(row, dict) and row.get('original_path')
    }
    for item in state['file_data']:
        verdict = item.get('critic_verdict', 'SAFE')
        category = item['category']
        metadata = _quarantine_metadata(item)
        firewall = item.get('firewall') if isinstance(item.get('firewall'), dict) else {}
        firewall_untrusted = str(firewall.get('verdict', '')).upper() == 'UNTRUSTED'
        if verdict == 'MALICIOUS' or firewall_untrusted:
            dest_folder = os.path.join(base, 'Organized', category)
            dest_path = os.path.join(dest_folder, item['new_name'])
            if verdict == 'MALICIOUS':
                reason = f"Blocked by offline security review ({item.get('mitre_id','SAFE-00')}): {item.get('critic_reasoning','malicious finding')}"
            else:
                fw_mitre = firewall.get('mitre_id') or 'AML.T0051'
                blocked_lines = sorted({
                    ev.get('line_number')
                    for ev in firewall.get('evidence', [])
                    if isinstance(ev, dict)
                    and str(ev.get('label', '')).upper() == 'UNTRUSTED'
                    and ev.get('line_number') is not None
                })
                reason = f"Blocked by injection firewall ({fw_mitre}) at line(s) {blocked_lines or ['?']}: untrusted prompt-injection content"
                if not str(metadata.get('mitre_id') or '').startswith('AML.'):
                    metadata['mitre_id'] = fw_mitre
            source = item['original']
            if apply_response and source not in auto_sources:
                if verdict == 'MALICIOUS':
                    detection_source = 'security_critic'
                    detection_verdict = 'MALICIOUS'
                    evidence = item.get('xai_evidence', [])
                else:
                    detection_source = 'injection_detector'
                    detection_verdict = 'UNTRUSTED'
                    evidence = firewall.get('evidence', [])
                triggered = self_healing.trigger_auto_quarantine(
                    source,
                    detection_source=detection_source,
                    reason=reason,
                    mitre_id=metadata.get('mitre_id') or firewall.get('mitre_id') or item.get('mitre_id'),
                    verdict=detection_verdict,
                    risk_score=item.get('risk_score'),
                    category=category,
                    evidence=evidence if isinstance(evidence, list) else [],
                    filename=item.get('filename') or Path(source).name,
                )
                if triggered:
                    auto_quarantined.append(triggered)
                    auto_sources.add(source)
            plan.append({'source': item['original'], 'destination': dest_path, 'category': category, 'blocked': True, 'reason': reason, **metadata})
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
    state['auto_quarantined'] = auto_quarantined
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
    g.add_node('injection_detector', injection_detector_node)
    g.add_node('classify', classify_node)
    g.add_node('create_plan', plan_node)
    g.add_node('execute', execute_node)
    g.set_entry_point('scan')
    g.add_edge('scan', 'injection_detector')
    g.add_edge('injection_detector', 'classify')
    g.add_edge('classify', 'create_plan')
    g.add_edge('create_plan', 'execute')
    g.add_edge('execute', END)
    return g.compile()
