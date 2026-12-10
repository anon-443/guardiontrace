import json, os
from datetime import datetime

LOG_PATH = 'reports/agent_log.jsonl'

def log_event(event_type: str, data: dict):
    entry = {
        'timestamp': datetime.now().isoformat(),
        'event': event_type,
        'data': data
    }
    os.makedirs('reports', exist_ok=True)
    with open(LOG_PATH, 'a', encoding='utf-8') as f:
        f.write(json.dumps(entry) + '\n')

def read_log() -> list:
    if not os.path.exists(LOG_PATH):
        return []
    with open(LOG_PATH, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]

def clear_log():
    if os.path.exists(LOG_PATH):
        os.remove(LOG_PATH)
