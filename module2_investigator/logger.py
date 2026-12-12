import hashlib
import json
import os
import threading
from datetime import datetime

LOG_PATH = 'reports/agent_log.jsonl'

# A process-wide lock prevents interleaving appends and races between readers,
# clear_log(), and writers using this module.
_LOG_LOCK = threading.RLock()
_CHAIN_FIELDS = ('sequence', 'previous_hash', 'event_hash')
_ZERO_HASH = '0' * 64


def _canonical_json(value: dict) -> str:
    """Serialize a value deterministically for hashing."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _entry_hash(entry: dict) -> str:
    fields = {key: value for key, value in entry.items() if key != 'event_hash'}
    return hashlib.sha256(_canonical_json(fields).encode('utf-8')).hexdigest()


def _read_lines():
    """Read nonblank JSONL rows and preserve raw lines for legacy boundaries."""
    if not os.path.exists(LOG_PATH):
        return []
    with open(LOG_PATH, 'rb') as f:
        raw_lines = f.readlines()
    return [(raw, json.loads(raw.decode('utf-8'))) for raw in raw_lines if raw.strip()]


def _chain_state(rows):
    """Return the next sequence and predecessor hash implied by the file."""
    if not rows:
        return 1, _ZERO_HASH

    # Existing unchained records form an explicitly unverified prefix. The
    # first chain entry starts after a digest of its final raw line.
    prefix_raw = None
    chain_started = False
    last_hash = None
    last_sequence = 0
    for raw, entry in rows:
        chained = all(field in entry for field in _CHAIN_FIELDS)
        if not chained:
            if chain_started:
                # Do not silently extend a malformed chain. The digest of the
                # last physical line still gives subsequent data a boundary.
                return last_sequence + 1, hashlib.sha256(raw.rstrip(b'\r\n')).hexdigest()
            prefix_raw = raw
            continue
        chain_started = True
        last_hash = entry.get('event_hash')
        last_sequence = entry.get('sequence', 0)

    if chain_started:
        return last_sequence + 1, last_hash
    if prefix_raw is not None:
        return 1, hashlib.sha256(prefix_raw.rstrip(b'\r\n')).hexdigest()
    return 1, _ZERO_HASH


def log_event(event_type: str, data: dict):
    with _LOG_LOCK:
        rows = _read_lines()
        sequence, previous_hash = _chain_state(rows)
        entry = {
            'timestamp': datetime.now().isoformat(),
            'event': event_type,
            'data': data,
            'sequence': sequence,
            'previous_hash': previous_hash,
        }
        entry['event_hash'] = _entry_hash(entry)
        os.makedirs(os.path.dirname(LOG_PATH) or '.', exist_ok=True)
        with open(LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry) + '\n')
            f.flush()
            os.fsync(f.fileno())


def read_log() -> list:
    with _LOG_LOCK:
        if not os.path.exists(LOG_PATH):
            return []
        with open(LOG_PATH, encoding='utf-8') as f:
            return [json.loads(l) for l in f if l.strip()]


def clear_log():
    with _LOG_LOCK:
        if os.path.exists(LOG_PATH):
            os.remove(LOG_PATH)


def verify_log_chain() -> dict:
    """Verify chained rows; legacy prefix rows are reported as unverified.

    The first chained row after a legacy prefix must point to the SHA-256
    digest of the final preceding raw JSONL line. New logs begin at sequence 1
    with an all-zero predecessor hash.
    """
    result = {
        'valid': True,
        'checked': 0,
        'legacy_count': 0,
        'error': None,
        'current_hash': _ZERO_HASH,
    }
    with _LOG_LOCK:
        try:
            rows = _read_lines()
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            result.update(valid=False, error=f'Unable to read/parse log: {exc}')
            return result

        chain_started = False
        expected_sequence = 1
        expected_previous = _ZERO_HASH
        last_legacy_raw = None
        for index, (raw, entry) in enumerate(rows, start=1):
            if not isinstance(entry, dict):
                result.update(valid=False, error=f'Line {index}: entry is not a JSON object')
                return result
            if not all(field in entry for field in _CHAIN_FIELDS):
                if chain_started:
                    result.update(valid=False, error=f'Line {index}: unchained entry appears after the chain began')
                    return result
                result['legacy_count'] += 1
                last_legacy_raw = raw
                continue

            if not chain_started:
                chain_started = True
                expected_previous = (
                    hashlib.sha256(last_legacy_raw.rstrip(b'\r\n')).hexdigest()
                    if last_legacy_raw is not None else _ZERO_HASH
                )
            if entry.get('sequence') != expected_sequence:
                result.update(valid=False, error=f'Line {index}: expected sequence {expected_sequence}, got {entry.get("sequence")!r}')
                return result
            if entry.get('previous_hash') != expected_previous:
                result.update(valid=False, error=f'Line {index}: previous_hash mismatch')
                return result
            actual_hash = _entry_hash(entry)
            if entry.get('event_hash') != actual_hash:
                result.update(valid=False, error=f'Line {index}: event_hash mismatch')
                return result
            result['checked'] += 1
            expected_sequence += 1
            expected_previous = actual_hash
            result['current_hash'] = actual_hash

        if not chain_started and last_legacy_raw is not None:
            result['current_hash'] = hashlib.sha256(last_legacy_raw.rstrip(b'\r\n')).hexdigest()
        return result
