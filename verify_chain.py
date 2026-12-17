"""Independent SHA-256 hash-chain verifier for GuardianTrace's audit log.

This module intentionally does not import the writer-side logger or depend on
any in-memory application state. Every call re-opens the JSONL file on disk,
recomputes each chained entry's digest, and validates each link against the
prior entry's stored hash.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any

LOG_PATH = os.environ.get("GUARDIANTRACE_AGENT_LOG", "reports/agent_log.jsonl")
ZERO_HASH = "0" * 64
_CHAIN_FIELDS = ("sequence", "previous_hash", "event_hash")
_LEGACY_HASH_FIELDS = ("prev_hash", "entry_hash")


def _recompute_entry_hash(entry: dict[str, Any]) -> str:
    """Recompute the SHA-256 digest of an entry excluding its stored hash."""
    payload = {key: value for key, value in entry.items() if key != "event_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _break_message(index: int) -> str:
    return f"Entry #{index} hash mismatch \u2014 chain invalid from here forward"


def _failure(
    index: int,
    timestamp: Any,
    reason: str,
    *,
    message: str | None = None,
    line_number: int | None = None,
    checked: int = 0,
    legacy_count: int = 0,
    legacy_verified: int = 0,
    entry_count: int = 0,
    current_hash: str | None = None,
    **details: Any,
) -> dict[str, Any]:
    text = message or _break_message(index)
    broken_at = {
        "entry_index": index,
        "line_number": line_number,
        "timestamp": timestamp,
        "reason": reason,
        "message": text,
        **details,
    }
    return {
        "valid": False,
        "checked": checked,
        "legacy_count": legacy_count,
        "legacy_verified": legacy_verified,
        "entry_count": entry_count,
        "current_hash": current_hash,
        "error": text,
        "message": text,
        "entry_index": index,
        "line_number": line_number,
        "timestamp": timestamp,
        "reason": reason,
        "broken_at": broken_at,
        "log_path": details.pop("log_path", None),
        **details,
    }


def verify_chain(log_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Re-read a hash-chained JSONL audit log from disk and verify it.

    Returns a JSON-serialisable report. On the first failure it returns the
    1-based entry index and timestamp where the chain breaks, with the message
    ``Entry #N hash mismatch — chain invalid from here forward``.
    """
    path = os.fspath(log_path) if log_path is not None else LOG_PATH
    base: dict[str, Any] = {
        "valid": True,
        "checked": 0,
        "legacy_count": 0,
        "legacy_verified": 0,
        "entry_count": 0,
        "current_hash": ZERO_HASH,
        "error": None,
        "message": "Chain Verified \u2705",
        "entry_index": None,
        "line_number": None,
        "timestamp": None,
        "reason": None,
        "broken_at": None,
        "log_path": path,
    }

    if not os.path.exists(path):
        base["empty"] = True
        base["exists"] = False
        return base

    try:
        with open(path, "rb") as handle:
            raw_lines = handle.readlines()
    except OSError as exc:
        base.update(valid=False, exists=True)
        base["error"] = f"Unable to read audit log: {exc}"
        base["message"] = base["error"]
        base["reason"] = "read_error"
        return base

    rows: list[tuple[int, int, bytes, dict[str, Any]]] = []
    entry_count = 0
    for line_number, raw in enumerate(raw_lines, start=1):
        if not raw.strip():
            continue
        entry_count += 1
        try:
            entry = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _failure(
                entry_count,
                None,
                "invalid_json",
                message=f"Entry #{entry_count} invalid JSON \u2014 chain invalid from here forward",
                line_number=line_number,
                entry_count=entry_count,
                log_path=path,
                detail=str(exc),
            )
        if not isinstance(entry, dict):
            return _failure(
                entry_count,
                None,
                "not_an_object",
                message=f"Entry #{entry_count} invalid entry \u2014 chain invalid from here forward",
                line_number=line_number,
                entry_count=entry_count,
                log_path=path,
            )
        rows.append((entry_count, line_number, raw, entry))

    base["entry_count"] = entry_count
    if entry_count == 0:
        base["empty"] = True
        base["exists"] = True
        return base

    chain_started = False
    expected_sequence = 1
    expected_previous = ZERO_HASH
    checked = 0
    legacy_count = 0
    legacy_verified = 0
    last_legacy_raw: bytes | None = None
    legacy_expected_hash = "GENESIS"

    for index, line_number, raw, entry in rows:
        timestamp = entry.get("timestamp")
        is_modern = all(field in entry for field in _CHAIN_FIELDS)

        if not is_modern:
            if chain_started:
                return _failure(
                    index,
                    timestamp,
                    "missing_chain_fields",
                    line_number=line_number,
                    checked=checked,
                    legacy_count=legacy_count,
                    legacy_verified=legacy_verified,
                    entry_count=entry_count,
                    current_hash=expected_previous,
                    log_path=path,
                )

            if any(field in entry for field in _LEGACY_HASH_FIELDS):
                if not all(field in entry for field in _LEGACY_HASH_FIELDS):
                    return _failure(
                        index,
                        timestamp,
                        "legacy_missing_hash_fields",
                        line_number=line_number,
                        checked=checked,
                        legacy_count=legacy_count,
                        legacy_verified=legacy_verified,
                        entry_count=entry_count,
                        current_hash=legacy_expected_hash,
                        log_path=path,
                    )
                stored_legacy_prev = entry.get("prev_hash")
                stored_legacy_hash = entry.get("entry_hash")
                if stored_legacy_prev != legacy_expected_hash:
                    return _failure(
                        index,
                        timestamp,
                        "legacy_previous_hash_mismatch",
                        line_number=line_number,
                        checked=checked,
                        legacy_count=legacy_count,
                        legacy_verified=legacy_verified,
                        entry_count=entry_count,
                        current_hash=legacy_expected_hash,
                        log_path=path,
                        expected_previous_hash=legacy_expected_hash,
                        stored_previous_hash=stored_legacy_prev,
                        stored_hash=stored_legacy_hash,
                    )
                legacy_payload = {
                    key: value
                    for key, value in entry.items()
                    if key not in _LEGACY_HASH_FIELDS
                }
                legacy_canonical = json.dumps(
                    legacy_payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                computed_legacy = hashlib.sha256(
                    (legacy_canonical + str(stored_legacy_prev)).encode("utf-8")
                ).hexdigest()
                if computed_legacy != stored_legacy_hash:
                    return _failure(
                        index,
                        timestamp,
                        "event_hash_mismatch",
                        line_number=line_number,
                        checked=checked,
                        legacy_count=legacy_count,
                        legacy_verified=legacy_verified,
                        entry_count=entry_count,
                        current_hash=legacy_expected_hash,
                        log_path=path,
                        stored_hash=stored_legacy_hash,
                        computed_hash=computed_legacy,
                    )
                legacy_expected_hash = stored_legacy_hash
                legacy_verified += 1

            legacy_count += 1
            last_legacy_raw = raw
            continue

        if not chain_started:
            chain_started = True
            expected_sequence = 1
            if last_legacy_raw is not None:
                expected_previous = hashlib.sha256(last_legacy_raw.rstrip(b"\r\n")).hexdigest()
            else:
                expected_previous = ZERO_HASH

        stored_previous = entry.get("previous_hash")
        stored_hash = entry.get("event_hash")
        computed_hash = _recompute_entry_hash(entry)

        if entry.get("sequence") != expected_sequence:
            return _failure(
                index,
                timestamp,
                "sequence_mismatch",
                line_number=line_number,
                checked=checked,
                legacy_count=legacy_count,
                legacy_verified=legacy_verified,
                entry_count=entry_count,
                current_hash=expected_previous,
                log_path=path,
                expected_sequence=expected_sequence,
                stored_sequence=entry.get("sequence"),
                stored_hash=stored_hash,
                computed_hash=computed_hash,
            )

        if stored_previous != expected_previous:
            return _failure(
                index,
                timestamp,
                "previous_hash_mismatch",
                line_number=line_number,
                checked=checked,
                legacy_count=legacy_count,
                legacy_verified=legacy_verified,
                entry_count=entry_count,
                current_hash=expected_previous,
                log_path=path,
                expected_previous_hash=expected_previous,
                stored_previous_hash=stored_previous,
                stored_hash=stored_hash,
                computed_hash=computed_hash,
            )

        if computed_hash != stored_hash:
            return _failure(
                index,
                timestamp,
                "event_hash_mismatch",
                line_number=line_number,
                checked=checked,
                legacy_count=legacy_count,
                legacy_verified=legacy_verified,
                entry_count=entry_count,
                current_hash=expected_previous,
                log_path=path,
                stored_hash=stored_hash,
                computed_hash=computed_hash,
            )

        checked += 1
        expected_sequence += 1
        expected_previous = stored_hash

    base.update(
        valid=True,
        checked=checked,
        legacy_count=legacy_count,
        legacy_verified=legacy_verified,
        entry_count=entry_count,
        current_hash=expected_previous,
        exists=True,
    )
    return base


verify_agent_log = verify_chain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify GuardianTrace's SHA-256 audit hash chain")
    parser.add_argument("log_path", nargs="?", default=LOG_PATH, help="Path to agent_log.jsonl")
    args = parser.parse_args(argv)
    result = verify_chain(args.log_path)
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0 if result.get("valid") else 1


if __name__ == "__main__":
    sys.exit(main())
