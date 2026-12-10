import os

SANDBOX_ROOT = None

def set_sandbox(root_path: str):
    global SANDBOX_ROOT
    SANDBOX_ROOT = os.path.abspath(root_path)

def is_safe_path(path: str) -> bool:
    if not SANDBOX_ROOT:
        return False
    abs_path = os.path.abspath(path)
    return abs_path.startswith(SANDBOX_ROOT)

def validate_plan(plan: list) -> list:
    safe = []
    for action in plan:
        src = action.get('source', '')
        dst = action.get('destination', '')
        if not is_safe_path(src) or not is_safe_path(dst):
            action['blocked'] = True
            action['reason'] = 'Path outside sandbox'
        elif '..' in src or '..' in dst:
            action['blocked'] = True
            action['reason'] = 'Path traversal detected'
        else:
            action['blocked'] = False
        safe.append(action)
    return safe
