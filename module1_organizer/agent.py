from langgraph.graph import StateGraph, END
from typing import TypedDict, List
from module1_organizer.file_reader import read_file
from module1_organizer.llm_classifier import classify_file
from module1_organizer.security_debate import run_three_agent_debate
from module1_organizer.rule_checker import validate_plan, set_sandbox, compute_sha256, verify_delete_hash
from module1_organizer.knowledge_base import build_kb, query_kb, collection
from module2_investigator.logger import log_event
import os, shutil, glob

class OrganizerState(TypedDict):
    folder_path: str
    files: List[str]
    file_data: List[dict]
    plan: List[dict]
    approved: bool
    results: List[dict]

_kb_ready = False

def _ensure_kb():
    global _kb_ready
    if not _kb_ready:
        if collection.count() == 0:
            build_kb()
        _kb_ready = True

def scan_node(state: OrganizerState) -> OrganizerState:
    folder = state['folder_path']
    set_sandbox(folder)
    all_files = []
    for ext in ['*.pdf','*.docx','*.txt','*.jpg','*.jpeg','*.png','*.xlsx','*.zip','*.py','*.js','*.ts','*.tsx','*.jsx','*.ps1','*.bat','*.cmd','*.sh','*.bash','*.html','*.htm','*.css','*.scss','*.sql','*.md','*.csv','*.tsv','*.json','*.yaml','*.yml','*.log','*.xml','*.toml','*.ini','*.conf','*.java','*.c','*.h','*.cpp','*.go','*.rs','*.rb','*.php']:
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
        hint = query_kb(info['text'][:500])
        log_event('retrieval', {'file': f, 'query': info['text'][:200], 'category': hint})
        cls = classify_file(info, rag_hint=hint)
        debate = run_three_agent_debate(info, {'category': cls['category'], 'destination_folder': os.path.join('Organized', cls['category']), 'reasoning': f"Classified as {cls['category']} using {cls.get('status', 'classifier')} semantic/file-type analysis."})
        log_event('file_classified', {'file': f, 'snippet': info['text'][:120], 'category': cls['category'], 'new_name': cls['filename'], 'rag_hint': hint})
        results.append({'original': f, 'category': cls['category'], 'new_name': cls['filename'], 'snippet': info['text'][:200], 'has_hidden_text': info.get('has_hidden_text', False), 'hidden_snippet': info.get('hidden_snippet', ''), **debate})
    state['file_data'] = results
    return state

def plan_node(state: OrganizerState) -> OrganizerState:
    plan = []
    base = state['folder_path']
    for item in state['file_data']:
        dest_folder = os.path.join(base, 'Organized', item['category'])
        dest_path = os.path.join(dest_folder, item['new_name'])
        metadata = {k: item.get(k) for k in ('mitre_id','ai_confidence','critic_reasoning','critic_verdict','risk_score','xai_evidence','debate_transcript','sensitive_data')}
        # Do not permit execution/movement of malicious findings; human approval remains required for other actions.
        if item.get('critic_verdict') == 'MALICIOUS':
            plan.append({'source': item['original'], 'destination': dest_path, 'category': item['category'], 'blocked': True, 'reason': f"Blocked by offline security review ({item.get('mitre_id','SAFE-00')}): {item.get('critic_reasoning','malicious finding')}", **metadata})
        else:
            plan.append({'source': item['original'], 'destination': dest_path, 'category': item['category'], **metadata})
    validated = validate_plan([p for p in plan if not p.get('blocked')])
    blocked_items = [p for p in plan if p.get('blocked')]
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
