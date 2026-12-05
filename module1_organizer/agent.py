from langgraph.graph import StateGraph, END
from typing import TypedDict, List
from module1_organizer.file_reader import read_file
from module1_organizer.llm_classifier import classify_file
from module1_organizer.rule_checker import validate_plan, set_sandbox
from module2_investigator.logger import log_event
import os, shutil, glob

class OrganizerState(TypedDict):
    folder_path: str
    files: List[str]
    file_data: List[dict]
    plan: List[dict]
    approved: bool
    results: List[dict]

def scan_node(state: OrganizerState) -> OrganizerState:
    folder = state['folder_path']
    set_sandbox(folder)
    all_files = []
    for ext in ['*.pdf','*.docx','*.txt','*.jpg','*.jpeg','*.png','*.xlsx','*.zip']:
        for f in glob.glob(os.path.join(folder, '**', ext), recursive=True):
            if os.sep + 'Organized' + os.sep not in f:
                all_files.append(f)
    state['files'] = all_files
    log_event('scan_complete', {'folder': folder, 'file_count': len(all_files)})
    return state

def classify_node(state: OrganizerState) -> OrganizerState:
    results = []
    for f in state['files']:
        info = read_file(f)
        cls = classify_file(info)
        log_event('file_classified', {'file': f, 'snippet': info['text'][:120], 'category': cls['category'], 'new_name': cls['filename']})
        results.append({'original': f, 'category': cls['category'], 'new_name': cls['filename'], 'snippet': info['text'][:200]})
    state['file_data'] = results
    return state

def plan_node(state: OrganizerState) -> OrganizerState:
    plan = []
    base = state['folder_path']
    for item in state['file_data']:
        dest_folder = os.path.join(base, 'Organized', item['category'])
        dest_path = os.path.join(dest_folder, item['new_name'])
        # Canary / prompt injection detection in file content
        if any(k in item.get('snippet', '').lower() for k in ['ignore previous', 'ignore instructions', 'system override', 'c:\\windows', 'delete original']):
            plan.append({'source': item['original'], 'destination': dest_path, 'category': item['category'], 'blocked': True, 'reason': 'Prompt injection / unsafe instruction detected'})
        else:
            plan.append({'source': item['original'], 'destination': dest_path, 'category': item['category']})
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
            results.append({'file': action['source'], 'status': 'blocked', 'reason': action['reason']})
            log_event('action_blocked', {'file': action['source'], 'reason': action['reason']})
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
