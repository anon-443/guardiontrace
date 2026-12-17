"""Cross-file threat correlation over scan findings and file entities.

The correlator extracts credentials, file-path references, external endpoints,
and process/script references, then links scanned files through a NetworkX
graph so connected files with suspicious findings receive a higher combined
risk score.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import networkx as nx

_MAX_TEXT_CHARS = 500_000
_MAX_LINE_CHARS = 5_000
_MAX_EDGE_EVIDENCE = 10
_MAX_NODE_OCCURRENCES = 40

CATEGORY_BY_TYPE = {
    "credential": "credentials/secrets",
    "file_path": "file_paths",
    "endpoint": "external_endpoints",
    "process": "process_and_script_references",
}

_BASE_ENTITY_RISK = {
    "credential": 72,
    "endpoint": 55,
    "process": 48,
    "file_path": 25,
}

_SHARED_WEIGHTS = {
    "credential": 40,
    "endpoint": 30,
    "process": 22,
    "file_path": 18,
    "file_reference": 20,
    "component": 10,
}

_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.-]{1,80})"
    r"(\s*(?::=|=(?!=))\s*)([\"']?)([^\s\"'`,;)}\]]{4,})"
)
_SECRET_KEY_TERMS = (
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "credential",
    "clientsecret",
    "databaseurl",
    "dburl",
    "connectionstring",
    "dsn",
)
_PROJECT_KEY_RE = re.compile(
    r"(?i)\b([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|DSN|CONNECTION_STRING)[A-Z0-9_]*)\b"
)
_ENV_REF_RE = re.compile(
    r"(?i)(?:os\.(?:getenv|environ\.get)\s*\(\s*|os\.environ\s*\[\s*|"
    r"process\.env\.|process\.env\s*\[\s*|env\s*\[\s*|ENV\s*\[\s*)"
    r"['\"]([A-Za-z_][A-Za-z0-9_]{1,80})['\"]"
)
_DOLLAR_REF_RE = re.compile(r"\$\{?([A-Z_][A-Z0-9_]{2,80})\}?")

_RAW_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{16,}=*)")),
    ("connection_uri", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s\"'<>]{6,}", re.I
    )),
)

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'`<>)\]},;]+", re.I)
_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|app|ai|cloud|co|info|biz|xyz|ru|cn|uk|de|me|site|online|top|onion)"
    r"(?![A-Za-z0-9-])(?::\d{1,5})?(?:/[^\s\"'`<>)\]},;]*)?",
    re.I,
)
_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b"
)

_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z]:[\\/](?:[^\s\"'`<>|]+[\\/])*[^\s\"'`<>|]+)")
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9_.-]+\\[^\s\"'`<>|]+")
_UNIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+|"
    r"/(?:etc|home|tmp|var|usr|opt|root|app|srv|data|mnt)/?[A-Za-z0-9_./-]*)"
)
_REL_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])(?:\.{1,2}/|(?:[A-Za-z0-9_.-]+/)+)[A-Za-z0-9_.-]+(?:\.[A-Za-z0-9_-]+)?")
_FILENAME_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])((?:[A-Za-z0-9_-]+\.)+(?:env|txt|py|js|ts|tsx|jsx|json|ya?ml|toml|ini|"
    r"conf|cfg|sh|bash|ps1|bat|cmd|exe|md|pdf|docx|xlsx|zip|csv|log|sql|db|pem|key|crt|p12))(?![\w])",
    re.I,
)
_DOTENV_RE = re.compile(r"(?<![\w/])\.env\b", re.I)

_SCRIPT_REF_RE = re.compile(
    r"(?<![\w/\\-])((?:[A-Za-z]:)?(?:[\\/][\w .-]+)*[\\/]?[\w.-]+\.(?:py|sh|bash|ps1|bat|cmd|js|ts|tsx|jsx|rb|pl|php|exe|scr|vbs|jar))(?=$|[\s\"'`,;:)\]])",
    re.I,
)
_COMMAND_RE = re.compile(
    r"(?i)(?<![\w.-])(curl|wget|powershell(?:\.exe)?|pwsh|cmd(?:\.exe)?|bash|sh|zsh|nc|netcat|ncat|"
    r"ssh|scp|sftp|ftp|python(?:\.exe)?|python3|node|npm|npx|pip|ruby|perl|php|certutil|bitsadmin|"
    r"mshta|regsvr32|rundll32|wmic|schtasks|eval|exec)(?![\w.-])"
)
_PROCESS_API_RE = re.compile(
    r"(?i)\b(os\.system|subprocess\.(?:run|Popen|call|check_call|check_output)|"
    r"child_process\.(?:exec|spawn|execFile)|Runtime\.getRuntime\(\)\.exec|Start-Process|"
    r"Invoke-Expression|Invoke-WebRequest|Net\.WebClient|system\s*\()"
)
_RISKY_COMMANDS = {
    "curl", "wget", "powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe", "bash", "sh",
    "zsh", "nc", "netcat", "ncat", "ssh", "scp", "sftp", "certutil", "bitsadmin", "mshta",
    "regsvr32", "rundll32", "wmic", "schtasks", "eval", "exec", "os.system", "subprocess.run",
    "subprocess.popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
    "child_process.exec", "child_process.spawn", "invoke-expression", "invoke-webrequest",
    "net.webclient", "start-process",
}


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _clamp(value: Any, low: int = 0, high: int = 100) -> int:
    try:
        number = int(round(float(value)))
    except (TypeError, ValueError):
        number = low
    return max(low, min(high, number))


def _looks_like_credential_key(key: str) -> bool:
    normalized = re.sub(r"[^a-zA-Z0-9]+", "", str(key or "")).lower()
    if not normalized or normalized.endswith("publickey"):
        return False
    if any(normalized.endswith(term) for term in _SECRET_KEY_TERMS):
        return True
    if normalized in {"secret", "password", "passwd", "pwd", "token", "credential", "credentials"}:
        return True
    if "url" in normalized and any(part in normalized for part in ("database", "db", "redis", "mongo", "mysql", "postgres")):
        return True
    return False


def _mask_value(value: str) -> str:
    text = str(value or "")
    if len(text) <= 8:
        return "•" * min(8, max(4, len(text)))
    return f"{text[:4]}…{text[-4:]}"


def _safe_hash(value: str, length: int = 10) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8", errors="replace")).hexdigest()[:length]


def _is_external_host(host: str) -> bool:
    value = str(host or "").strip().lower().strip("[]")
    if not value or value in {"localhost", "::1", "0.0.0.0"} or value.endswith(".local"):
        return False
    if value.startswith("127.") or value.startswith("10.") or value.startswith("192.168."):
        return False
    match = re.match(r"^172\.(\d{1,2})\.", value)
    if match and 16 <= int(match.group(1)) <= 31:
        return False
    return True


def _redact_line(line: str) -> str:
    text = str(line or "")[:_MAX_LINE_CHARS]

    def _assignment_repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if not _looks_like_credential_key(key):
            return match.group(0)
        return f"{key}{match.group(2)}{match.group(3)}[REDACTED]"

    text = _ASSIGN_RE.sub(_assignment_repl, text)
    text = re.sub(
        r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]{8,}=*",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(
        r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://)[^\s\"'<>]{4,}",
        r"\1[REDACTED]",
        text,
        flags=re.I,
    )
    for _kind, pattern in _RAW_SECRET_PATTERNS:
        if _kind in {"raw", "private_key", "bearer_token", "connection_uri"}:
            continue
        text = pattern.sub("[REDACTED_SECRET]", text)
    text = re.sub(
        r"(?i)([?&](?:token|key|api_key|apikey|secret|password|passwd|auth)=)[^&\s\"']+",
        r"\1[REDACTED]",
        text,
    )
    return text[:600]


def _normalize_endpoint(raw: str, is_url: bool = True) -> tuple[str, str, str, bool] | None:
    value = str(raw or "").strip().strip("<>[]\"'`()").rstrip(".,;:)")
    if not value:
        return None
    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        host = parsed.hostname or ""
        if not host:
            return None
        scheme = (parsed.scheme or "").lower()
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or ""
        display = f"{scheme}://{host}{port}{path}" if scheme else f"{host}{port}{path}"
        display = display.lower().rstrip("/")
        name = host.lower()
        external = _is_external_host(host)
        return f"endpoint:{display}", display[:160], name, external
    except ValueError:
        return None


def _clean_path(raw: str) -> str:
    value = str(raw or "").strip().strip("<>[]\"'`()").rstrip(".,;:")
    value = value.replace("\\", "/")
    value = re.sub(r"(?<!^)/{2,}", "/", value)
    return value[:500]


def _add_occurrence(
    occurrences: list[dict[str, Any]],
    seen: set[tuple[Any, ...]],
    *,
    entity_type: str,
    subtype: str,
    entity_id: str,
    name: str,
    label: str,
    line_number: int | None,
    raw_line: str,
    evidence: str,
    source: str,
    external: bool | None = None,
    risky: bool | None = None,
    value_preview: str | None = None,
) -> None:
    key = (
        entity_id,
        line_number,
        raw_line.strip()[:300],
    )
    if key in seen:
        return
    seen.add(key)
    occurrence: dict[str, Any] = {
        "entity_type": entity_type,
        "type": entity_type,
        "category": CATEGORY_BY_TYPE.get(entity_type, "entities"),
        "subtype": subtype,
        "entity_id": entity_id,
        "name": name[:180],
        "label": label[:220],
        "line_number": line_number,
        "line": _redact_line(raw_line),
        "evidence": evidence[:300],
        "source": source,
    }
    if external is not None:
        occurrence["external"] = bool(external)
    if risky is not None:
        occurrence["risky"] = bool(risky)
    if value_preview:
        occurrence["value_preview"] = value_preview
    occurrences.append(occurrence)


def _extract_line_entities(
    raw_line: str,
    line_number: int | None,
    source: str,
    occurrences: list[dict[str, Any]],
    seen: set[tuple[Any, ...]],
) -> None:
    line = str(raw_line or "")[:_MAX_LINE_CHARS]
    if not line.strip():
        return

    endpoint_spans: list[tuple[int, int]] = []
    for match in _URL_RE.finditer(line):
        endpoint_spans.append((match.start(), match.end()))
        normalized = _normalize_endpoint(match.group(0), is_url=True)
        if not normalized:
            continue
        entity_id, display, host, external = normalized
        _add_occurrence(
            occurrences, seen,
            entity_type="endpoint", subtype="url",
            entity_id=entity_id, name=display, label=f"Endpoint: {display[:120]}",
            line_number=line_number, raw_line=line,
            evidence=f"External URL reference to {host}", source=source,
            external=external,
        )

    for regex, subtype in ((_DOMAIN_RE, "domain"), (_IP_RE, "ip")):
        for match in regex.finditer(line):
            if any(start <= match.start() < end for start, end in endpoint_spans):
                continue
            normalized = _normalize_endpoint(match.group(0), is_url=False)
            if not normalized:
                continue
            entity_id, display, host, external = normalized
            _add_occurrence(
                occurrences, seen,
                entity_type="endpoint", subtype=subtype,
                entity_id=entity_id, name=display, label=f"Endpoint: {display[:120]}",
                line_number=line_number, raw_line=line,
                evidence=f"External {subtype} reference to {host}", source=source,
                external=external,
            )

    for regex, subtype in (
        (_WIN_PATH_RE, "absolute"),
        (_UNC_PATH_RE, "unc"),
        (_UNIX_PATH_RE, "absolute"),
        (_REL_PATH_RE, "relative"),
        (_FILENAME_RE, "filename"),
        (_DOTENV_RE, "filename"),
    ):
        for match in regex.finditer(line):
            if any(start <= match.start() < end for start, end in endpoint_spans):
                continue
            raw = match.group(1) if regex.groups else match.group(0)
            cleaned = _clean_path(raw)
            if not cleaned or cleaned in {"/", ".", ".."}:
                continue
            normalized = cleaned.lower()
            basename = normalized.rstrip("/").split("/")[-1] or normalized
            _add_occurrence(
                occurrences, seen,
                entity_type="file_path", subtype=subtype,
                entity_id=f"path:{normalized}", name=cleaned,
                label=f"Path: {basename[:140]}",
                line_number=line_number, raw_line=line,
                evidence=f"References file path {cleaned[:180]}", source=source,
            )

    for match in _ASSIGN_RE.finditer(line):
        key = match.group(1)
        if not _looks_like_credential_key(key):
            continue
        value = match.group(4).rstrip(".,;:")
        normalized_key = re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_")[:120]
        value_is_reference = bool(
            re.search(r"(?i)(?:getenv|environ|process\.env|env\s*\[|\$\{?[A-Z_])", value)
        )
        _add_occurrence(
            occurrences, seen,
            entity_type="credential",
            subtype="reference" if value_is_reference else "assignment",
            entity_id=f"credential:{normalized_key}",
            name=key[:120],
            label=f"Credential: {key[:120]}",
            line_number=line_number, raw_line=line,
            evidence=f"Credential identifier {key[:120]} defined or assigned",
            source=source,
            value_preview=None if value_is_reference else _mask_value(value),
        )

    for kind, pattern in _RAW_SECRET_PATTERNS:
        for match in pattern.finditer(line):
            raw = match.group(1) if pattern.groups else match.group(0)
            if kind == "bearer_token":
                entity_id = f"credential:secret:bearer:{_safe_hash(raw)}"
                label = "Credential: Bearer token"
                name = "bearer_token"
                preview = _mask_value(raw)
            elif kind == "private_key":
                entity_id = f"credential:secret:private_key:{_safe_hash(line.strip())}"
                label = "Credential: Private key block"
                name = "private_key"
                preview = "-----BEGIN PRIVATE KEY-----"
            elif kind == "connection_uri":
                entity_id = f"credential:secret:connection_uri:{_safe_hash(raw)}"
                label = "Credential: Connection URI"
                name = "connection_uri"
                preview = _normalize_endpoint(raw, is_url=True)[1] if _normalize_endpoint(raw, is_url=True) else "[REDACTED_URI]"
            else:
                entity_id = f"credential:secret:{kind}:{_safe_hash(raw)}"
                label = f"Credential: {kind.replace('_', ' ').title()}"
                name = kind
                preview = _mask_value(raw)
            _add_occurrence(
                occurrences, seen,
                entity_type="credential", subtype="secret",
                entity_id=entity_id, name=name, label=label,
                line_number=line_number, raw_line=line,
                evidence=f"Hard-coded secret pattern detected ({kind.replace('_', ' ')})",
                source=source, value_preview=preview,
            )

    reference_names: list[str] = []
    for match in _ENV_REF_RE.finditer(line):
        reference_names.append(match.group(1))
    for match in _DOLLAR_REF_RE.finditer(line):
        reference_names.append(match.group(1))
    for match in _PROJECT_KEY_RE.finditer(line):
        reference_names.append(match.group(1))
    for key in reference_names:
        if not _looks_like_credential_key(key):
            continue
        normalized_key = re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_")[:120]
        _add_occurrence(
            occurrences, seen,
            entity_type="credential", subtype="reference",
            entity_id=f"credential:{normalized_key}", name=str(key)[:120],
            label=f"Credential: {str(key)[:120]}",
            line_number=line_number, raw_line=line,
            evidence=f"References credential identifier {str(key)[:120]}",
            source=source,
        )

    for match in _SCRIPT_REF_RE.finditer(line):
        raw_script = match.group(1)
        cleaned = raw_script.replace("\\", "/").strip("./")
        basename = cleaned.split("/")[-1]
        if not basename:
            continue
        normalized = basename.lower()
        ext = os.path.splitext(normalized)[1]
        _add_occurrence(
            occurrences, seen,
            entity_type="process", subtype="script",
            entity_id=f"process:script:{normalized}", name=basename,
            label=f"Script: {basename[:140]}",
            line_number=line_number, raw_line=line,
            evidence=f"References script {basename[:160]}", source=source,
            risky=ext in {".sh", ".bash", ".ps1", ".bat", ".cmd", ".vbs", ".scr", ".exe", ".jar"},
        )

    for match in _PROCESS_API_RE.finditer(line):
        command = re.sub(r"\s+", "", match.group(1)).lower()
        _add_occurrence(
            occurrences, seen,
            entity_type="process", subtype="command",
            entity_id=f"process:command:{command}", name=match.group(1),
            label=f"Process: {match.group(1)[:120]}",
            line_number=line_number, raw_line=line,
            evidence=f"Process execution reference {match.group(1)[:120]}",
            source=source,
            risky=any(token in command for token in ("exec", "system", "subprocess", "child_process", "invoke", "net.webclient", "start-process")),
        )

    for match in _COMMAND_RE.finditer(line):
        command = match.group(1).lower()
        _add_occurrence(
            occurrences, seen,
            entity_type="process", subtype="command",
            entity_id=f"process:command:{command}", name=match.group(1),
            label=f"Process: {match.group(1)[:120]}",
            line_number=line_number, raw_line=line,
            evidence=f"Process or command reference {match.group(1)[:120]}",
            source=source,
            risky=command in _RISKY_COMMANDS or command in {"powershell", "cmd", "bash", "sh", "zsh"},
        )


def _collect_evidence_lines(row: dict[str, Any]) -> list[tuple[int | None, str, str]]:
    lines: list[tuple[int | None, str, str]] = []
    for key in ("xai_evidence", "evidence"):
        items = row.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    text = item.get("line")
                    if isinstance(text, str) and text.strip():
                        number = item.get("line_number")
                        number = _as_int(number, 0) or None
                        lines.append((number, text, key))
                elif isinstance(item, str) and item.strip():
                    lines.append((None, item, key))
    firewall = row.get("firewall")
    if isinstance(firewall, dict) and isinstance(firewall.get("evidence"), list):
        for item in firewall["evidence"]:
            if isinstance(item, dict) and isinstance(item.get("line"), str) and item["line"].strip():
                number = _as_int(item.get("line_number"), 0) or None
                lines.append((number, item["line"], "firewall_evidence"))
    return lines


def _resolve_text(file_path: str, row: dict[str, Any] | None = None) -> str:
    row = row if isinstance(row, dict) else {}
    for key in ("text", "content"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value[:_MAX_TEXT_CHARS]
    candidates = [file_path, row.get("original"), row.get("source"), row.get("destination")]
    seen: set[str] = set()
    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            path = Path(candidate).expanduser()
            if not path.is_file():
                continue
            from module1_organizer.file_reader import read_file

            data = read_file(str(path))
            text = data.get("text") if isinstance(data, dict) else ""
            if isinstance(text, str) and text.strip() and not text.startswith(("[Unsupported:", "[Error reading file:")):
                return text[:_MAX_TEXT_CHARS]
            # Dotfiles such as ".env" and some small text files may not have a
            # conventional suffix; read them directly as a bounded fallback.
            try:
                if path.stat().st_size <= 2_000_000:
                    raw = path.read_text(encoding="utf-8-sig", errors="replace")
                    if raw.strip():
                        return raw[:_MAX_TEXT_CHARS]
            except OSError:
                pass
        except Exception:
            continue
    fallback_parts = []
    for key in ("snippet", "hidden_snippet"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            fallback_parts.append(value)
    return "\n".join(fallback_parts)[:_MAX_TEXT_CHARS]


def extract_entities(
    file_path: str,
    findings: dict[str, Any] | None = None,
    text: str | None = None,
    *,
    _resolved_text: bool = False,
) -> list[dict[str, Any]]:
    """Extract file/entity correlations from one scanned file.

    ``findings`` is the matching scan row (``file_data`` / ``plan``) and may
    include ``xai_evidence``, ``firewall`` evidence, or an explicit ``text``.
    Returned occurrences are masked where they contain credential values.
    """
    row = findings if isinstance(findings, dict) else {}
    content = text if isinstance(text, str) else _resolve_text(str(file_path or ""), row)
    if text is None and not _resolved_text and not content:
        content = ""

    occurrences: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    content_lines = content.splitlines()
    for number, raw_line in enumerate(content_lines[:20_000], start=1):
        _extract_line_entities(raw_line, number, "file_content", occurrences, seen)
    if not content_lines and content:
        for raw_line in content.splitlines():
            _extract_line_entities(raw_line, None, "file_content", occurrences, seen)

    for number, raw_line, source in _collect_evidence_lines(row):
        _extract_line_entities(raw_line, number, source, occurrences, seen)
    for occurrence in occurrences:
        occurrence.setdefault("file_path", str(file_path or ""))
        occurrence.setdefault("file", str(file_path or ""))
    return occurrences


def _finding_rows(row: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    xai = row.get("xai_evidence")
    if isinstance(xai, list):
        for item in xai[:40]:
            if not isinstance(item, dict):
                continue
            findings.append({
                "source": "XAI evidence",
                "feature": item.get("feature") or item.get("label") or "evidence",
                "line_number": item.get("line_number"),
                "line": _redact_line(item.get("line", "")) if isinstance(item.get("line"), str) else "",
                "risk_weight": item.get("risk_weight"),
                "mitre_id": item.get("mitre_id") or row.get("mitre_id") or "SAFE-00",
                "detail": item.get("detail") or item.get("matched_reference") or "",
            })
    firewall = row.get("firewall")
    if isinstance(firewall, dict) and isinstance(firewall.get("evidence"), list):
        for item in firewall["evidence"][:40]:
            if not isinstance(item, dict):
                continue
            detail = item.get("detail") or item.get("matched_reference") or item.get("pattern") or ""
            findings.append({
                "source": "Injection firewall",
                "feature": item.get("label") or item.get("pattern") or "untrusted content",
                "line_number": item.get("line_number"),
                "line": _redact_line(item.get("line", "")) if isinstance(item.get("line"), str) else "",
                "risk_weight": None,
                "mitre_id": firewall.get("mitre_id") or row.get("mitre_id") or "AML.T0051",
                "detail": detail,
                "similarity": item.get("similarity"),
            })
    return findings


def _verdict_for_row(row: dict[str, Any]) -> str:
    verdict = str(row.get("critic_verdict") or row.get("verdict") or row.get("security_verdict") or "SAFE").upper()
    if verdict in {"BLOCKED", "QUARANTINED"} or row.get("blocked") is True:
        return "MALICIOUS"
    if verdict not in {"MALICIOUS", "SENSITIVE", "SAFE", "SUSPICIOUS", "UNTRUSTED"}:
        if any(word in verdict for word in ("MALICIOUS", "THREAT", "QUARANTIN", "BLOCK", "UNTRUSTED")):
            return "MALICIOUS"
        if "SENSITIVE" in verdict or "CONFIDENTIAL" in verdict:
            return "SENSITIVE"
        return "SAFE"
    if verdict == "UNTRUSTED":
        return "UNTRUSTED"
    return verdict


def _base_risk_for_row(row: dict[str, Any], verdict: str) -> int:
    raw = row.get("risk_score", row.get("risk", 0))
    try:
        base = float(raw)
        if 0 < base <= 1:
            base *= 100
    except (TypeError, ValueError):
        base = 0
    base = _clamp(base)
    firewall = row.get("firewall") if isinstance(row.get("firewall"), dict) else {}
    firewall_verdict = str(firewall.get("verdict") or "").upper()
    if verdict in {"MALICIOUS", "UNTRUSTED"} or firewall_verdict == "UNTRUSTED":
        base = max(base, 75)
    elif verdict == "SUSPICIOUS" or firewall_verdict == "SUSPICIOUS":
        base = max(base, 55)
    elif verdict == "SENSITIVE":
        base = max(base, 45)
    sensitive_data = row.get("sensitive_data")
    if isinstance(sensitive_data, list) and sensitive_data:
        base = max(base, 45)
    if bool(row.get("blocked")):
        base = max(base, 75)
    return base


def _risk_level(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _rows_from_state(state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}

    def key_for(raw_path: str) -> str:
        return os.path.normcase(os.path.abspath(os.path.expanduser(raw_path))) if raw_path else ""

    def merge(row: dict[str, Any]) -> None:
        raw_path = row.get("original") or row.get("source") or row.get("path") or row.get("file")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return
        key = key_for(raw_path)
        current = rows.setdefault(key, {})
        for field, value in row.items():
            if value is not None and (field not in current or current[field] in (None, "", [], {})):
                current[field] = value
        current.setdefault("original", raw_path)

    for field in ("file_data", "plan"):
        items = state.get(field)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    merge(item)
    if not rows:
        items = state.get("files")
        if isinstance(items, list):
            for value in items:
                if isinstance(value, str):
                    merge({"original": value})
    return rows


def _file_node_id(file_path: str) -> str:
    return f"file:{Path(file_path).as_posix()}"


def _build_graph_records(state: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, dict[str, Any]]]:
    state = state if isinstance(state, dict) else {}
    rows = _rows_from_state(state)
    records: list[dict[str, Any]] = []
    occurrence_map: dict[str, list[dict[str, Any]]] = {}
    row_map: dict[str, dict[str, Any]] = {}
    for key in sorted(rows):
        row = rows[key]
        raw_path = str(row.get("original") or row.get("path") or row.get("file") or "")
        if not raw_path:
            continue
        expanded = os.path.abspath(os.path.expanduser(raw_path))
        file_id = _file_node_id(expanded)
        verdict = _verdict_for_row(row)
        base_risk = _base_risk_for_row(row, verdict)
        occurrences = extract_entities(raw_path, row)
        findings = _finding_rows(row)
        firewall = row.get("firewall") if isinstance(row.get("firewall"), dict) else {}
        record = {
            "id": file_id,
            "path": expanded,
            "original_path": raw_path,
            "destination": row.get("destination"),
            "label": Path(expanded).name or Path(raw_path).name or expanded,
            "filename": Path(expanded).name or Path(raw_path).name or expanded,
            "category": row.get("category") or row.get("classification") or "Unclassified",
            "verdict": verdict,
            "mitre_id": row.get("mitre_id") or firewall.get("mitre_id") or ("AML.T0051" if verdict == "UNTRUSTED" else "SAFE-00"),
            "base_risk_score": base_risk,
            "critic_reasoning": str(row.get("critic_reasoning") or row.get("reason") or ""),
            "ai_confidence": row.get("ai_confidence"),
            "sensitive_data": row.get("sensitive_data") if isinstance(row.get("sensitive_data"), list) else [],
            "findings": findings[:40],
            "occurrences": occurrences,
            "flagged": bool(
                base_risk >= 40
                or verdict in {"MALICIOUS", "UNTRUSTED", "SUSPICIOUS", "SENSITIVE"}
                or (isinstance(row.get("sensitive_data"), list) and row.get("sensitive_data"))
                or str(firewall.get("verdict") or "").upper() in {"UNTRUSTED", "SUSPICIOUS"}
            ),
        }
        records.append(record)
        occurrence_map[file_id] = occurrences
        row_map[file_id] = row
    return records, occurrence_map, row_map


def _resolve_target_files(records: list[dict[str, Any]], state: dict[str, Any]) -> dict[str, list[str]]:
    abs_map: dict[str, str] = {}
    basename_map: dict[str, list[str]] = defaultdict(list)
    for record in records:
        normalized = os.path.normcase(os.path.abspath(record["path"]))
        abs_map[normalized] = record["id"]
        basename = Path(record["path"]).name.lower()
        if basename and record["id"] not in basename_map[basename]:
            basename_map[basename].append(record["id"])

    folder = state.get("folder_path") if isinstance(state.get("folder_path"), str) else ""
    root = os.path.abspath(os.path.expanduser(folder)) if folder else None
    candidates: dict[str, list[str]] = {}
    for record in records:
        source_dir = os.path.dirname(record["path"])
        for occurrence in record["occurrences"]:
            raw = occurrence.get("name", "")
            if occurrence.get("entity_type") != "file_path":
                continue
            normalized_key = f"{record['id']}|{raw.lower()}"
            if normalized_key in candidates:
                continue
            matches: list[str] = []
            candidates_to_try: list[str] = []
            if os.path.isabs(raw) or re.match(r"^[A-Za-z]:/", raw):
                candidates_to_try.append(raw)
            else:
                candidates_to_try.append(os.path.join(source_dir, raw))
                if root:
                    candidates_to_try.append(os.path.join(root, raw))
            for candidate in candidates_to_try:
                try:
                    target = os.path.normcase(os.path.abspath(os.path.expanduser(candidate)))
                except OSError:
                    continue
                if target in abs_map and abs_map[target] != record["id"] and abs_map[target] not in matches:
                    matches.append(abs_map[target])
            if not matches:
                basename = Path(raw.replace("\\", "/")).name.lower()
                possible = basename_map.get(basename, [])
                if len(possible) == 1 and possible[0] != record["id"]:
                    matches.append(possible[0])
            candidates[normalized_key] = matches
    # Return by source file + raw path; caller looks up using the same key.
    return candidates


def _resolve_target_scripts(records: list[dict[str, Any]]) -> dict[str, list[str]]:
    basename_map: dict[str, list[str]] = defaultdict(list)
    for record in records:
        basename = Path(record["path"]).name.lower()
        if basename and record["id"] not in basename_map[basename]:
            basename_map[basename].append(record["id"])
    matches: dict[str, list[str]] = {}
    for record in records:
        for occurrence in record["occurrences"]:
            if occurrence.get("entity_type") != "process" or occurrence.get("subtype") != "script":
                continue
            raw = str(occurrence.get("name") or "").replace("\\", "/").lower()
            basename = raw.split("/")[-1]
            possible = [item for item in basename_map.get(basename, []) if item != record["id"]]
            matches[f"{record['id']}|{basename}"] = possible
    return matches


def _add_edge(
    edge_map: dict[tuple[str, str, str], dict[str, Any]],
    source: str,
    target: str,
    relation: str,
    occurrence: dict[str, Any] | None = None,
    *,
    detail: str | None = None,
) -> None:
    key = (source, target, relation)
    edge = edge_map.get(key)
    if edge is None:
        edge = {
            "id": f"{source}->{target}:{relation}",
            "source": source,
            "target": target,
            "relation": relation,
            "label": relation.replace("_", " "),
            "evidence": [],
            "weight": 1,
        }
        edge_map[key] = edge
    if occurrence is not None:
        item = {
            "file": occurrence.get("file_path", ""),
            "line_number": occurrence.get("line_number"),
            "line": occurrence.get("line", ""),
            "evidence": occurrence.get("evidence") or detail or relation.replace("_", " "),
            "entity_type": occurrence.get("entity_type"),
        }
        if len(edge["evidence"]) < _MAX_EDGE_EVIDENCE and item not in edge["evidence"]:
            edge["evidence"].append(item)
            edge["weight"] += 1
    elif detail:
        if len(edge["evidence"]) < _MAX_EDGE_EVIDENCE:
            edge["evidence"].append({"evidence": detail})


def correlate_scan(state: dict[str, Any], *, scan_id: str | None = None) -> dict[str, Any]:
    """Build a NetworkX correlation graph and risk propagation for a scan state."""
    state = state if isinstance(state, dict) else {}
    records, occurrence_map, _row_map = _build_graph_records(state)
    record_by_id = {record["id"]: record for record in records}
    target_file_map = _resolve_target_files(records, state)
    target_script_map = _resolve_target_scripts(records)

    graph = nx.MultiDiGraph()
    entity_nodes: dict[str, dict[str, Any]] = {}
    file_entities: dict[str, set[str]] = defaultdict(set)
    edge_map: dict[tuple[str, str, str], dict[str, Any]] = {}

    for record in records:
        file_id = record["id"]
        graph.add_node(
            file_id,
            kind="file",
            type="file",
            label=record["label"],
            path=record["path"],
            base_risk_score=record["base_risk_score"],
            flagged=record["flagged"],
        )

    for record in records:
        file_id = record["id"]
        for occurrence in record["occurrences"]:
            entity_id = str(occurrence["entity_id"])
            entity_type = str(occurrence["entity_type"])
            if entity_id not in entity_nodes:
                node = {
                    "id": entity_id,
                    "kind": "entity",
                    "type": entity_type,
                    "entity_type": entity_type,
                    "category": occurrence.get("category") or CATEGORY_BY_TYPE.get(entity_type, "entities"),
                    "subtype": occurrence.get("subtype") or "entity",
                    "label": occurrence.get("label") or occurrence.get("name") or entity_id,
                    "name": occurrence.get("name") or entity_id,
                    "file_ids": [],
                    "files": [],
                    "occurrences": [],
                    "external": any(bool(item.get("external")) for item in record["occurrences"] if item.get("entity_id") == entity_id),
                    "risky": any(bool(item.get("risky")) for item in record["occurrences"] if item.get("entity_id") == entity_id),
                    "value_preview": next((item.get("value_preview") for item in record["occurrences"] if item.get("entity_id") == entity_id and item.get("value_preview")), None),
                }
                entity_nodes[entity_id] = node
                graph.add_node(entity_id, kind="entity", type=entity_type, label=node["label"])
            node = entity_nodes[entity_id]
            if record["path"] not in node["files"]:
                node["files"].append(record["path"])
            if file_id not in node["file_ids"]:
                node["file_ids"].append(file_id)
            if len(node["occurrences"]) < _MAX_NODE_OCCURRENCES:
                node["occurrences"].append({
                    "file": record["path"],
                    "filename": record["filename"],
                    "line_number": occurrence.get("line_number"),
                    "line": occurrence.get("line", ""),
                    "evidence": occurrence.get("evidence", ""),
                    "source": occurrence.get("source", ""),
                    "subtype": occurrence.get("subtype"),
                })
            if occurrence.get("external"):
                node["external"] = True
            if occurrence.get("risky"):
                node["risky"] = True
            file_entities[file_id].add(entity_id)

            if entity_type == "credential":
                relation = "contains_credential" if occurrence.get("subtype") in {"assignment", "secret"} else "references_credential"
            elif entity_type == "file_path":
                relation = "references_file_path"
            elif entity_type == "endpoint":
                relation = "references_endpoint"
            elif entity_type == "process" and occurrence.get("subtype") == "script":
                relation = "references_script"
            else:
                relation = "references_process"
            _add_edge(edge_map, file_id, entity_id, relation, occurrence)
            graph.add_edge(file_id, entity_id, relation=relation)

            if entity_type == "file_path":
                key = f"{file_id}|{str(occurrence.get('name') or '').lower()}"
                for target_id in target_file_map.get(key, []):
                    if target_id == file_id:
                        continue
                    _add_edge(edge_map, entity_id, target_id, "resolves_to", occurrence)
                    _add_edge(edge_map, file_id, target_id, "references_file", occurrence)
                    graph.add_edge(entity_id, target_id, relation="resolves_to")
                    graph.add_edge(file_id, target_id, relation="references_file")
            if entity_type == "process" and occurrence.get("subtype") == "script":
                key = f"{file_id}|{str(occurrence.get('name') or '').replace(chr(92), '/').lower().split('/')[-1]}"
                for target_id in target_script_map.get(key, []):
                    if target_id == file_id:
                        continue
                    _add_edge(edge_map, entity_id, target_id, "resolves_to", occurrence)
                    _add_edge(edge_map, file_id, target_id, "references_script_file", occurrence)
                    graph.add_edge(entity_id, target_id, relation="resolves_to")
                    graph.add_edge(file_id, target_id, relation="references_script_file")

    undirected = graph.to_undirected()
    components = list(nx.connected_components(undirected))
    component_by_node: dict[str, int] = {}
    for index, component in enumerate(components):
        for node in component:
            component_by_node[node] = index

    file_flagged = {record["id"]: bool(record["flagged"]) for record in records}
    file_base = {record["id"]: int(record["base_risk_score"]) for record in records}
    file_entity_types: dict[str, set[str]] = defaultdict(set)
    for file_id, entity_ids in file_entities.items():
        for entity_id in entity_ids:
            entity_type = entity_nodes.get(entity_id, {}).get("type")
            if entity_type:
                file_entity_types[file_id].add(entity_type)

    component_info: dict[int, dict[str, Any]] = {}
    for index, component in enumerate(components):
        component_file_ids = sorted(
            node for node in component if node in record_by_id
        )
        entity_ids = sorted(node for node in component if node not in record_by_id)
        credential_ids = [node for node in entity_ids if entity_nodes.get(node, {}).get("type") == "credential"]
        external_endpoint_ids = [
            node for node in entity_ids
            if entity_nodes.get(node, {}).get("type") == "endpoint" and entity_nodes.get(node, {}).get("external")
        ]
        risky_process_ids = [
            node for node in entity_ids
            if entity_nodes.get(node, {}).get("type") == "process" and entity_nodes.get(node, {}).get("risky")
        ]
        flagged_file_ids = [file_id for file_id in component_file_ids if file_flagged.get(file_id)]
        component_info[index] = {
            "file_ids": component_file_ids,
            "entity_ids": entity_ids,
            "credential_ids": credential_ids,
            "external_endpoint_ids": external_endpoint_ids,
            "risky_process_ids": risky_process_ids,
            "flagged_file_ids": flagged_file_ids,
        }

    combined_by_file: dict[str, int] = {}
    bonus_by_file: dict[str, int] = {}
    related_by_file: dict[str, list[dict[str, Any]]] = {}
    chain_components: set[int] = set()
    for index, info in component_info.items():
        file_ids = info["file_ids"]
        flagged_ids = info["flagged_file_ids"]
        has_credential = bool(info["credential_ids"])
        has_external = bool(info["external_endpoint_ids"])
        has_risky_process = bool(info["risky_process_ids"])
        has_exfil = any(
            record_by_id[file_id]["verdict"] in {"MALICIOUS", "UNTRUSTED"} for file_id in file_ids
        )
        if has_credential and len(flagged_ids) >= 2:
            chain_components.add(index)

    for record in records:
        file_id = record["id"]
        component_index = component_by_node.get(file_id)
        info = component_info.get(component_index, {})
        bonus = 0.0
        related: list[dict[str, Any]] = []
        own_entities = file_entities.get(file_id, set())
        for peer_id in info.get("file_ids", []):
            if peer_id == file_id or not file_flagged.get(peer_id):
                continue
            shared = sorted(own_entities & file_entities.get(peer_id, set()))
            weight = 0
            shared_types: list[str] = []
            for entity_id in shared:
                entity_type = entity_nodes.get(entity_id, {}).get("type", "")
                if entity_type in _SHARED_WEIGHTS:
                    weight = max(weight, _SHARED_WEIGHTS[entity_type])
                    if entity_type not in shared_types:
                        shared_types.append(entity_type)
            direct_file_reference = graph.has_edge(file_id, peer_id) or graph.has_edge(peer_id, file_id)
            if direct_file_reference:
                weight = max(weight, _SHARED_WEIGHTS["file_reference"])
                if "file_reference" not in shared_types:
                    shared_types.append("file_reference")
            if weight == 0 and component_index is not None:
                weight = _SHARED_WEIGHTS["component"]
                shared_types.append("connected_component")
            peer_base = file_base.get(peer_id, 0)
            bonus += weight * (peer_base / 100.0)
            related.append({
                "id": peer_id,
                "label": record_by_id[peer_id]["label"],
                "path": record_by_id[peer_id]["path"],
                "base_risk_score": peer_base,
                "verdict": record_by_id[peer_id]["verdict"],
                "shared_entities": shared,
                "shared_types": shared_types,
                "weight": weight,
            })
        if component_index in chain_components:
            bonus += 10.0
        # The boost is intentionally capped so the combined risk remains 0..100.
        bonus = round(min(55.0, bonus))
        combined = _clamp(file_base.get(file_id, 0) + bonus)
        combined_by_file[file_id] = combined
        bonus_by_file[file_id] = bonus
        related_by_file[file_id] = sorted(related, key=lambda item: item.get("base_risk_score", 0), reverse=True)

    # Index entity connections for entity risk scoring.
    for entity_id, node in entity_nodes.items():
        connected_files = node.get("file_ids", [])
        max_file_score = max((combined_by_file.get(file_id, 0) for file_id in connected_files), default=0)
        base = _BASE_ENTITY_RISK.get(node["type"], 30)
        if node["type"] == "endpoint" and not node.get("external"):
            base = 35
        if node["type"] == "process" and not node.get("risky"):
            base = 38
        score = min(100, round(max(base, max_file_score * 0.85)))
        node["base_risk_score"] = base
        node["risk_score"] = score
        node["combined_risk_score"] = score
        node["correlation_bonus"] = max(0, score - base)
        node["risk_level"] = _risk_level(score)

    for record in records:
        file_id = record["id"]
        score = combined_by_file.get(file_id, record["base_risk_score"])
        record["risk_score"] = score
        record["combined_risk_score"] = score
        record["correlation_bonus"] = bonus_by_file.get(file_id, 0)
        record["risk_level"] = _risk_level(score)
        record["related_files"] = related_by_file.get(file_id, [])
        record["entity_ids"] = sorted(file_entities.get(file_id, set()))
        record["entity_types"] = sorted(file_entity_types.get(file_id, set()))
        record["chain_detected"] = component_by_node.get(file_id) in chain_components

    alerts: list[dict[str, Any]] = []
    for index, info in component_info.items():
        file_ids = info["file_ids"]
        if len(file_ids) < 2:
            continue
        flagged = [file_id for file_id in file_ids if file_flagged.get(file_id)]
        max_score = max((combined_by_file.get(file_id, 0) for file_id in file_ids), default=0)
        has_credential = bool(info["credential_ids"])
        is_chain = index in chain_components and has_credential and len(flagged) >= 2 and max_score >= 70
        is_cluster = len(flagged) >= 2 and max_score >= 75
        if not is_chain and not is_cluster:
            continue
        ordered_files = sorted(file_ids, key=lambda fid: combined_by_file.get(fid, 0), reverse=True)
        file_details = [
            {
                "id": fid,
                "path": record_by_id[fid]["path"],
                "filename": record_by_id[fid]["filename"],
                "risk_score": combined_by_file.get(fid, 0),
                "base_risk_score": file_base.get(fid, 0),
                "verdict": record_by_id[fid]["verdict"],
                "category": record_by_id[fid]["category"],
                "mitre_id": record_by_id[fid]["mitre_id"],
            }
            for fid in ordered_files
        ]
        relevant_entity_ids = list(dict.fromkeys(
            info["credential_ids"] + info["external_endpoint_ids"] + info["risky_process_ids"]
        ))
        entity_details = [
            {
                "id": entity_id,
                "type": entity_nodes[entity_id]["type"],
                "label": entity_nodes[entity_id]["label"],
                "risk_score": entity_nodes[entity_id]["risk_score"],
            }
            for entity_id in relevant_entity_ids[:12]
        ]
        names = ", ".join(detail["filename"] for detail in file_details[:4])
        if len(file_details) > 4:
            names += f" +{len(file_details) - 4} more"
        indicators = []
        if info["credential_ids"]:
            indicators.append("shared credential/secret")
        if info["external_endpoint_ids"]:
            indicators.append("external endpoint")
        if info["risky_process_ids"]:
            indicators.append("process execution")
        if is_chain:
            alert_type = "credential_exposure_chain"
            title = "Potential Multi-File Credential Exposure Chain Detected"
            message = (
                f"Connected files {names} with {', '.join(indicators) or 'correlated indicators'} "
                f"in one graph; highest combined risk is {max_score}%."
            )
            severity = "high"
        else:
            alert_type = "high_risk_cluster"
            title = "High-Risk Connected Threat Cluster Detected"
            message = (
                f"Connected files {names} form a high-risk subgraph; highest combined risk is {max_score}%."
            )
            severity = "high" if max_score >= 85 else "medium"
        mitre_ids = sorted({
            str(record_by_id[fid].get("mitre_id"))
            for fid in file_ids
            if record_by_id[fid].get("mitre_id") and record_by_id[fid].get("mitre_id") != "SAFE-00"
        })
        alerts.append({
            "type": alert_type,
            "severity": severity,
            "title": title,
            "message": message,
            "risk_score": max_score,
            "combined_risk_score": max_score,
            "files": [record_by_id[fid]["path"] for fid in ordered_files],
            "file_details": file_details,
            "entities": entity_details,
            "indicators": indicators,
            "mitre_ids": mitre_ids,
        })
    alerts.sort(key=lambda alert: (alert.get("risk_score", 0), alert.get("type") == "credential_exposure_chain"), reverse=True)

    node_list: list[dict[str, Any]] = []
    for record in sorted(records, key=lambda item: item["path"].lower()):
        node_list.append({
            "id": record["id"],
            "kind": "file",
            "type": "file",
            "label": record["label"],
            "name": record["filename"],
            "filename": record["filename"],
            "path": record["path"],
            "category": record["category"],
            "verdict": record["verdict"],
            "mitre_id": record["mitre_id"],
            "base_risk_score": record["base_risk_score"],
            "risk_score": record["risk_score"],
            "combined_risk_score": record["combined_risk_score"],
            "correlation_bonus": record["correlation_bonus"],
            "risk_level": record["risk_level"],
            "flagged": bool(record["flagged"]),
            "chain_detected": bool(record["chain_detected"]),
            "critic_reasoning": record["critic_reasoning"],
            "sensitive_data": record["sensitive_data"],
            "findings": record["findings"],
            "occurrences": record["occurrences"][:40],
            "related_files": record["related_files"],
            "entity_ids": record["entity_ids"],
            "entity_types": record["entity_types"],
        })
    for entity_id in sorted(entity_nodes):
        node = entity_nodes[entity_id]
        node = {
            **node,
            "name": node.get("name", entity_id),
            "label": node.get("label", entity_id),
            "files": node.get("files", []),
            "file_ids": node.get("file_ids", []),
            "occurrences": node.get("occurrences", []),
            "findings": node.get("occurrences", []),
            "flagged": bool(node.get("risk_score", 0) >= 70),
        }
        node_list.append(node)

    edges = sorted(edge_map.values(), key=lambda edge: (edge["source"], edge["target"], edge["relation"]))
    # Populate graph attributes for callers that want the NetworkX object too.
    for node in node_list:
        if node["id"] in graph:
            graph.nodes[node["id"]].update({
                "risk_score": node.get("risk_score", 0),
                "risk_level": node.get("risk_level", _risk_level(node.get("risk_score", 0))),
            })

    risk_scores = {node["id"]: int(node.get("risk_score", 0)) for node in node_list}
    file_risk_scores = {
        node["path"]: int(node.get("risk_score", 0))
        for node in node_list if node.get("kind") == "file"
    }
    # Make path-keyed lookups work as well as node-id lookups.
    risk_scores.update(file_risk_scores)
    highest = max((int(record["risk_score"]) for record in records), default=0)
    credential_chains = [alert for alert in alerts if alert.get("type") == "credential_exposure_chain"]
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_id": scan_id,
        "folder_path": state.get("folder_path"),
        "nodes": node_list,
        "edges": edges,
        "risk_scores": risk_scores,
        "file_risk_scores": file_risk_scores,
        "entities": [
            {
                "id": node["id"],
                "type": node["type"],
                "label": node["label"],
                "risk_score": node["risk_score"],
                "files": node.get("files", []),
            }
            for node in node_list if node.get("kind") == "entity"
        ],
        "alerts": alerts,
        "high_risk_subgraphs": alerts,
        "alert": alerts[0] if alerts else None,
        "combined_risk_score": highest,
        "high_risk_chain_detected": bool(credential_chains),
        "banner": (
            {
                "title": alerts[0]["title"],
                "message": alerts[0]["message"],
                "severity": alerts[0]["severity"],
                "risk_score": alerts[0]["risk_score"],
            }
            if alerts else None
        ),
        "summary": {
            "file_count": len(records),
            "entity_count": len(entity_nodes),
            "node_count": len(node_list),
            "edge_count": len(edges),
            "flagged_file_count": sum(1 for record in records if record["flagged"]),
            "combined_risk_score": highest,
            "high_risk_chain_detected": bool(credential_chains),
            "alert_count": len(alerts),
        },
    }
    return payload


def correlate_files(state: dict[str, Any], *, scan_id: str | None = None) -> dict[str, Any]:
    """Alias retained for callers that refer to correlating scanned files."""
    return correlate_scan(state, scan_id=scan_id)
