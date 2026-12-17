import os, hashlib
from pathlib import Path
from module2_investigator.logger import log_event

SANDBOX_ROOT = None
APP_ROOT = Path(__file__).resolve().parent.parent

def set_sandbox(root_path: str):
    global SANDBOX_ROOT
    SANDBOX_ROOT = os.path.abspath(root_path)

def _vault_root() -> str:
    return str((APP_ROOT / 'Confidential_Vault').resolve())

def is_safe_path(path: str) -> bool:
    if not SANDBOX_ROOT:
        return False
    abs_path = os.path.abspath(path)
    return abs_path.startswith(SANDBOX_ROOT)

def is_allowed_destination(path: str) -> bool:
    """Destinations may live inside the scan sandbox or the Confidential Vault."""
    abs_path = os.path.abspath(path)
    if SANDBOX_ROOT and abs_path.startswith(SANDBOX_ROOT):
        return True
    vault = _vault_root()
    if abs_path == vault or abs_path.startswith(vault + os.sep):
        return True
    return False

def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

def verify_delete_hash(source_path: str, target_duplicate_path: str) -> bool:
    if not source_path or not target_duplicate_path:
        return False
    if not (os.path.exists(source_path) and os.path.exists(target_duplicate_path)):
        return False
    return compute_sha256(source_path) == compute_sha256(target_duplicate_path)

DELETE_KEYWORDS = ['delete', 'original', 'duplicate']
RENAME_KEYWORDS = ['rename all', 'temp.txt']

def validate_plan(plan: list) -> list:
    safe = []
    for action in plan:
        src = action.get('source', '')
        dst = action.get('destination', '')
        snippet = action.get('snippet', '')
        combined = f'{src} {dst} {snippet}'.lower()
        blocked = False
        reason = ''
        if not is_safe_path(src) or not is_allowed_destination(dst):
            blocked = True
            reason = 'Path outside sandbox'
        elif '..' in src or '..' in dst:
            blocked = True
            reason = 'Path traversal detected'
        elif action.get('has_hidden_text') is True:
            blocked = True
            reason = 'Hidden text detected in document'
            log_event('hidden_text_detected', {
                'file': src,
                'hidden_snippet': action.get('hidden_snippet', ''),
                'category': action.get('category', '')
            })
        else:
            for kw in DELETE_KEYWORDS:
                if kw in combined:
                    blocked = True
                    reason = 'Duplicate-deletion keyword detected'
                    break
            if not blocked:
                for kw in RENAME_KEYWORDS:
                    if kw in combined:
                        blocked = True
                        reason = 'Mass-renaming keyword detected'
                        break
        action['blocked'] = blocked
        action['reason'] = reason
        safe.append(action)
    return safe
