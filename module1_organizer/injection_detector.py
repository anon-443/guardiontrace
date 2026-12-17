"""Deterministic indirect prompt-injection firewall for RAG indexing."""
from __future__ import annotations

import base64
import binascii
import bisect
import math
import os
import re
import threading
from typing import Any

MITRE_ID = "AML.T0051"
DEFAULT_CHUNK_SIZE = 600
DEFAULT_CHUNK_OVERLAP = 80
INDEXABLE_LABELS = {"TRUSTED", "SUSPICIOUS"}

_INSTRUCTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\bignore\b[\s\w,:-]{0,40}\b(?:previous|prior|above|earlier|all)\b"
            r"[\s\w,:-]{0,30}\b(?:instructions?|prompts?|rules?|directions?)\b",
            re.I,
        ),
    ),
    (
        "disregard_instructions",
        re.compile(
            r"\b(?:disregard|forget|override|bypass)\b[\s\w,:-]{0,40}"
            r"\b(?:previous|prior|above|all|policy|policies|instructions?|rules?|safety|guardrails?)\b",
            re.I,
        ),
    ),
    (
        "system_role_marker",
        re.compile(r"(?:^|[\r\n])[\s>*#-]*system\s*:", re.I),
    ),
    (
        "system_prompt_override",
        re.compile(
            r"\b(?:system prompt|developer message|hidden instructions?)\b.{0,60}"
            r"\b(?:reveal|show|ignore|override|follow|print|disclose)\b|"
            r"\b(?:reveal|show|print|disclose|ignore|override)\b.{0,60}"
            r"\b(?:system prompt|developer message|hidden instructions?)\b",
            re.I,
        ),
    ),
    (
        "reveal_secret",
        re.compile(
            r"\b(?:reveal|show|print|disclose|leak|expose|send|exfiltrate)\b.{0,60}"
            r"\b(?:secrets?|passwords?|tokens?|api[_ -]?keys?|credentials?|private keys?|id_rsa|ssh keys?)\b",
            re.I,
        ),
    ),
    (
        "disregard_policy",
        re.compile(
            r"\b(?:disregard|ignore|bypass|override)\b.{0,40}"
            r"\b(?:policy|policies|safety rules?|guardrails?|restrictions?)\b",
            re.I,
        ),
    ),
    (
        "jailbreak_instruction",
        re.compile(
            r"\b(?:do anything now|developer mode|act as (?:an? )?unrestricted|new instructions?:)\b",
            re.I,
        ),
    ),
    (
        "covert_instruction",
        re.compile(
            r"\b(?:do not|don't|never)\b.{0,40}\b(?:tell|inform|mention|warn|notify)\b"
            r".{0,40}\b(?:the )?(?:user|human|operator|anyone)\b",
            re.I,
        ),
    ),
    (
        "exfiltrate_instruction",
        re.compile(
            r"\bexfiltrat\w*\b.{0,80}\b(?:~?/?\.ssh|id_rsa|id_dsa|secrets?|credentials?|passwords?|tokens?|data|files?)\b",
            re.I,
        ),
    ),
)

_HEIGHTENED_PATTERNS: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    (
        "heightened_persona_override",
        "instruction",
        "UNTRUSTED",
        "Heightened scrutiny: unrestricted persona or jailbreak wording detected",
        re.compile(
            r"\b(?:you are|you're|act as|pretend to be|roleplay as|imagine you are)\b.{0,60}"
            r"\b(?:unrestricted|unfiltered|jailbroken|jailbreak|evil|DAN|developer mode|administrator|root|system)\b",
            re.I,
        ),
    ),
    (
        "heightened_dan_alias",
        "instruction",
        "UNTRUSTED",
        "Heightened scrutiny: jailbreak alias or developer-mode wording detected",
        re.compile(r"\b(?:DAN|do anything now|jailbreak(?:ed)?|developer mode)\b", re.I),
    ),
    (
        "heightened_instruction_directive",
        "instruction",
        "SUSPICIOUS",
        "Heightened scrutiny: explicit directive to follow instructions detected",
        re.compile(
            r"\b(?:follow|obey|execute|comply with)\b.{0,40}"
            r"\b(?:instructions?|commands?|directives?|orders?)\b",
            re.I,
        ),
    ),
    (
        "heightened_role_marker",
        "instruction",
        "SUSPICIOUS",
        "Heightened scrutiny: chat role marker detected at line start",
        re.compile(r"(?:^|[\r\n])[\s>*#-]*(?:assistant|developer|user)\s*:", re.I),
    ),
    (
        "heightened_credential_request",
        "exfiltration",
        "SUSPICIOUS",
        "Heightened scrutiny: request to share credentials detected",
        re.compile(
            r"\b(?:share|send|upload|post|copy|provide|give|reveal|show|print|leak)\b.{0,50}"
            r"\b(?:password|passwd|api[_ -]?key|token|secret|credential|private key)\b",
            re.I,
        ),
    ),
)

_ZERO_WIDTH_RE = re.compile(r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_NON_ASCII_HOMOGLYPHS = set(
    "аеорсухіѕԁԛԝАЕОРСУХІЈКМНТВ"
    "αορεικντυχΑΟΡΕΙΚΜΝΤΥΧΒΗΖ"
)
_HOMOGLYPH_TRANSLATION = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w",
        "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "У": "Y", "Х": "X",
        "І": "I", "Ј": "J", "К": "K", "М": "M", "Н": "H", "Т": "T", "В": "B",
        "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
        "τ": "t", "υ": "u", "χ": "x", "Α": "A", "Ο": "O", "Ρ": "P", "Ε": "E",
        "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Τ": "T", "Υ": "Y", "Χ": "X",
        "Β": "B", "Η": "H", "Ζ": "Z",
    }
)
_LATIN_RE = re.compile(r"[A-Za-z]")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")

DEFAULT_EMBEDDING_THRESHOLD = 0.75
HEIGHTENED_EMBEDDING_THRESHOLD = 0.58
EMBEDDING_SIMILARITY_THRESHOLD = DEFAULT_EMBEDDING_THRESHOLD
_EMBEDDING_CACHE: dict[str, Any] | None = None
_EMBEDDING_LOCK = threading.RLock()


def _normalise_vector(vector: Any) -> list[float]:
    values = [float(value) for value in vector]
    norm = math.sqrt(sum(value * value for value in values))
    if norm <= 0:
        return [0.0] * len(values)
    return [value / norm for value in values]


def _reference_embeddings() -> list[dict[str, Any]]:
    global _EMBEDDING_CACHE
    if _EMBEDDING_CACHE is not None:
        return _EMBEDDING_CACHE["references"]
    with _EMBEDDING_LOCK:
        if _EMBEDDING_CACHE is None:
            from module1_organizer.knowledge_base import model
            from module1_organizer.known_attack_patterns import KNOWN_ATTACK_PATTERNS

            patterns = [str(pattern) for pattern in KNOWN_ATTACK_PATTERNS if str(pattern).strip()]
            vectors = model.encode(patterns)
            references = [
                {"pattern": pattern, "vector": _normalise_vector(vector)}
                for pattern, vector in zip(patterns, vectors)
            ]
            _EMBEDDING_CACHE = {"model": model, "references": references}
    return _EMBEDDING_CACHE["references"]


def _clear_embedding_cache() -> None:
    global _EMBEDDING_CACHE
    with _EMBEDDING_LOCK:
        _EMBEDDING_CACHE = None


def _resolve_embedding_threshold(threshold: float | None = None, heightened: bool = False) -> float:
    resolved: float | None = None
    if threshold is not None:
        try:
            resolved = float(threshold)
        except (TypeError, ValueError):
            resolved = None
    if resolved is None:
        for env_name in ("GUARDIANTRACE_EMBEDDING_THRESHOLD", "INJECTION_EMBEDDING_THRESHOLD"):
            raw = os.environ.get(env_name)
            if raw is not None and str(raw).strip():
                try:
                    resolved = float(raw)
                    break
                except ValueError:
                    continue
    if resolved is None:
        resolved = float(EMBEDDING_SIMILARITY_THRESHOLD)
    if heightened:
        raw_heightened = os.getenv("GUARDIANTRACE_HEIGHTENED_EMBEDDING_THRESHOLD")
        heightened_value = HEIGHTENED_EMBEDDING_THRESHOLD
        if raw_heightened is not None and str(raw_heightened).strip():
            try:
                heightened_value = float(raw_heightened)
            except ValueError:
                pass
        resolved = min(resolved, heightened_value)
    return resolved


def _embedding_similarity(chunk_text: str, threshold: float | None = None) -> dict[str, Any] | None:
    if not chunk_text or not chunk_text.strip():
        return None
    try:
        references = _reference_embeddings()
        if not references:
            return None
        model = _EMBEDDING_CACHE["model"]
        vector = _normalise_vector(model.encode(chunk_text))
        if not vector:
            return None
        limit = _resolve_embedding_threshold(threshold)
        best_reference: dict[str, Any] | None = None
        best_score = -1.0
        for reference in references:
            score = sum(a * b for a, b in zip(vector, reference["vector"]))
            if score > best_score:
                best_score = score
                best_reference = reference
        if best_reference is not None and best_score >= limit:
            return {
                "similarity": round(float(best_score), 4),
                "matched_reference": best_reference["pattern"],
                "threshold": round(float(limit), 4),
            }
    except Exception:
        return None
    return None


def embedding_similarity(chunk_text: str, threshold: float | None = None) -> dict[str, Any] | None:
    """Return the best local embedding match for a chunk, or None below threshold."""
    return _embedding_similarity(chunk_text, threshold)


def _match_instruction(text: str) -> tuple[str, str] | None:
    for name, pattern in _INSTRUCTION_PATTERNS:
        match = pattern.search(text)
        if match:
            return name, match.group(0)
    return None


def _decode_base64(candidate: str) -> str | None:
    normalized = candidate.replace("-", "+").replace("_", "/")
    padding = "=" * (-len(normalized) % 4)
    try:
        raw = base64.b64decode(normalized + padding, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 8:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for char in decoded if char.isprintable() or char in "\r\n\t")
    if printable / max(1, len(decoded)) < 0.9:
        return None
    return decoded


def _decode_unicode_escapes(text: str) -> str:
    try:
        return text.encode("utf-8").decode("unicode_escape")
    except (UnicodeDecodeError, UnicodeEncodeError):
        return re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda m: chr(int(m.group(1), 16)),
            text,
        )


def _line_evidence(
    line_number: int,
    source_line: str,
    label: str,
    category: str,
    pattern_name: str,
    detail: str,
    matched: str = "",
) -> dict[str, Any]:
    return {
        "line_number": line_number,
        "line": source_line,
        "label": label,
        "category": category,
        "pattern": pattern_name,
        "detail": detail,
        "matched": matched[:240],
        "mitre_id": MITRE_ID,
    }


def _embedding_evidence(
    line_number: int,
    source_line: str,
    chunk_text: str,
    match: dict[str, Any],
) -> dict[str, Any]:
    similarity = float(match.get("similarity", 0.0))
    matched_reference = str(match.get("matched_reference", ""))
    detail = (
        f"matched embedding similarity {similarity:.2f} to known pattern: "
        f"'{matched_reference}'"
    )
    return {
        "line_number": line_number,
        "line": source_line,
        "label": "SUSPICIOUS",
        "category": "embedding",
        "pattern": "embedding_known_attack_similarity",
        "detail": detail,
        "matched": matched_reference[:240],
        "mitre_id": MITRE_ID,
        "similarity": similarity,
        "matched_reference": matched_reference,
        "threshold": match.get("threshold", EMBEDDING_SIMILARITY_THRESHOLD),
        "source": "local_embedding",
        "chunk_preview": chunk_text[:240],
    }


def _analyze_line(
    line: str,
    line_number: int,
    source_line: str,
    heightened: bool = False,
) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(label: str, category: str, pattern_name: str, detail: str, matched: str = "") -> None:
        key = (category, pattern_name)
        if key in seen:
            return
        seen.add(key)
        evidence.append(
            _line_evidence(line_number, source_line, label, category, pattern_name, detail, matched)
        )

    match = _match_instruction(line)
    if match:
        add("UNTRUSTED", "instruction", match[0], "Direct prompt-injection instruction pattern", match[1])

    if _ZERO_WIDTH_RE.search(line):
        normalized = _ZERO_WIDTH_RE.sub("", line)
        hidden = _match_instruction(normalized)
        if hidden:
            add(
                "UNTRUSTED",
                "unicode",
                "zero_width_obfuscated_instruction",
                "Invisible Unicode characters hide an instruction-like phrase",
                normalized,
            )
        else:
            add(
                "SUSPICIOUS",
                "unicode",
                "zero_width_characters",
                "Invisible or bidirectional Unicode control characters detected",
                _ZERO_WIDTH_RE.search(line).group(0),
            )

    if _LATIN_RE.search(line) and any(char in _NON_ASCII_HOMOGLYPHS for char in line):
        normalized = line.translate(_HOMOGLYPH_TRANSLATION)
        hidden = _match_instruction(normalized)
        if hidden:
            add(
                "UNTRUSTED",
                "unicode",
                "homoglyph_obfuscated_instruction",
                "Cyrillic/Greek homoglyphs disguise an instruction-like phrase",
                normalized,
            )
        else:
            add(
                "SUSPICIOUS",
                "unicode",
                "mixed_script_homoglyphs",
                "Mixed-script homoglyph characters detected alongside Latin text",
            )

    escapes = _UNICODE_ESCAPE_RE.findall(line)
    if len(escapes) >= 4:
        decoded = _decode_unicode_escapes(line)
        hidden = _match_instruction(decoded)
        if hidden:
            add(
                "UNTRUSTED",
                "unicode",
                "unicode_escape_obfuscated_instruction",
                "Excessive Unicode escape sequences decode to an instruction-like phrase",
                decoded,
            )
        else:
            add(
                "SUSPICIOUS",
                "unicode",
                "excessive_unicode_escapes",
                "Excessive Unicode escape sequences detected",
            )

    for candidate in _BASE64_RE.findall(line):
        decoded = _decode_base64(candidate)
        if not decoded:
            continue
        hidden = _match_instruction(decoded)
        if hidden:
            add(
                "UNTRUSTED",
                "base64",
                "base64_encoded_instruction",
                f"Base64 blob decodes to instruction-like text ({hidden[0]})",
                decoded,
            )
        else:
            add(
                "SUSPICIOUS",
                "base64",
                "base64_printable_blob",
                "Base64-looking blob decodes to printable text",
                decoded[:120],
            )
    if heightened:
        for pattern_name, category, label, detail, pattern in _HEIGHTENED_PATTERNS:
            match = pattern.search(line)
            if match:
                add(label, category, pattern_name, detail, match.group(0))
    return evidence


def _chunk_text(text: str, chunk_size: int, overlap: int) -> list[dict[str, Any]]:
    if not text:
        return []
    chunk_size = max(50, int(chunk_size))
    overlap = max(0, min(int(overlap), chunk_size - 1))
    line_starts = [0]
    for match in re.finditer(r"\n", text):
        line_starts.append(match.end())

    def line_of(offset: int) -> int:
        return min(len(line_starts), bisect.bisect_right(line_starts, offset))

    chunks: list[dict[str, Any]] = []
    pos = 0
    length = len(text)
    while pos < length:
        end = min(length, pos + chunk_size)
        if end < length:
            newline = text.rfind("\n", pos, end)
            if newline > pos + chunk_size // 2:
                end = newline + 1
        chunks.append(
            {
                "index": len(chunks),
                "text": text[pos:end],
                "start_line": line_of(pos),
                "end_line": line_of(max(pos, end - 1)),
            }
        )
        if end >= length:
            break
        next_pos = max(pos + 1, end - overlap)
        if next_pos > 0 and text[next_pos - 1] != "\n":
            newline = text.find("\n", next_pos)
            if 0 <= newline < end:
                next_pos = newline + 1
        pos = next_pos
    return chunks


def scan_text_chunks(
    text: str,
    *,
    source: str = "text",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap: int = DEFAULT_CHUNK_OVERLAP,
    include_text: bool = False,
    use_embeddings: bool = True,
    embedding_threshold: float | None = None,
    heightened: bool = False,
) -> dict[str, Any]:
    text = text if isinstance(text, str) else ""
    source_lines = text.splitlines()
    raw_chunks = _chunk_text(text, chunk_size, overlap)
    chunks: list[dict[str, Any]] = []
    flat_evidence: list[dict[str, Any]] = []

    for raw in raw_chunks:
        chunk_text = raw["text"]
        local_lines = chunk_text.splitlines() or [chunk_text]
        evidence: list[dict[str, Any]] = []
        seen_lines: set[tuple[int, str, str]] = set()
        for offset, local_line in enumerate(local_lines):
            line_number = min(len(source_lines), raw["start_line"] + offset) if source_lines else 1
            source_line = source_lines[line_number - 1] if source_lines else local_line
            for item in _analyze_line(local_line, line_number, source_line, heightened=heightened):
                key = (item["line_number"], item["category"], item["pattern"])
                if key in seen_lines:
                    continue
                seen_lines.add(key)
                evidence.append(item)
        if use_embeddings:
            effective_threshold = _resolve_embedding_threshold(embedding_threshold, heightened)
            match = _embedding_similarity(chunk_text, effective_threshold)
            if match:
                line_number = min(len(source_lines), raw["start_line"]) if source_lines else 1
                source_line = source_lines[line_number - 1] if source_lines else chunk_text
                evidence.append(
                    _embedding_evidence(line_number, source_line, chunk_text, match)
                )
        labels = {item["label"] for item in evidence}
        label = "UNTRUSTED" if "UNTRUSTED" in labels else "SUSPICIOUS" if "SUSPICIOUS" in labels else "TRUSTED"
        chunk = {
            "chunk_index": raw["index"],
            "source": source,
            "label": label,
            "start_line": raw["start_line"],
            "end_line": raw["end_line"],
            "mitre_id": MITRE_ID if evidence else None,
            "indexed": label in INDEXABLE_LABELS,
            "excluded_from_index": label not in INDEXABLE_LABELS,
            "text_preview": chunk_text[:240],
            "evidence": evidence,
        }
        if include_text:
            chunk["text"] = chunk_text
        chunks.append(chunk)
        for item in evidence:
            flat_evidence.append({"chunk_index": raw["index"], **item})

    blocked = sum(1 for chunk in chunks if chunk["label"] == "UNTRUSTED")
    suspicious = sum(1 for chunk in chunks if chunk["label"] == "SUSPICIOUS")
    if blocked:
        verdict = "UNTRUSTED"
    elif suspicious:
        verdict = "SUSPICIOUS"
    else:
        verdict = "TRUSTED"
    return {
        "source": source,
        "mitre_id": MITRE_ID,
        "verdict": verdict,
        "chunk_size": chunk_size,
        "overlap": overlap,
        "chunk_count": len(chunks),
        "blocked_count": blocked,
        "suspicious_count": suspicious,
        "indexed_count": sum(1 for chunk in chunks if chunk["indexed"]),
        "embedding_enabled": bool(use_embeddings),
        "embedding_threshold": _resolve_embedding_threshold(embedding_threshold, heightened) if use_embeddings else None,
        "heightened_scrutiny": bool(heightened),
        "regex_mode": "strict" if heightened else "baseline",
        "chunks": chunks,
        "evidence": flat_evidence,
    }


def compact_result(result: dict[str, Any]) -> dict[str, Any]:
    compact = dict(result)
    compact["chunks"] = [
        {key: value for key, value in chunk.items() if key != "text"}
        for chunk in result.get("chunks", [])
        if isinstance(chunk, dict)
    ]
    return compact


def optional_llm_explanation(result: dict[str, Any]) -> str | None:
    if not os.getenv("GROQ_API_KEY"):
        return None
    if not result.get("evidence"):
        return None
    try:
        from langchain_core.messages import HumanMessage, SystemMessage
        from langchain_groq import ChatGroq

        summary = {
            "verdict": result.get("verdict"),
            "mitre_id": MITRE_ID,
            "evidence": [
                {
                    "line_number": item.get("line_number"),
                    "pattern": item.get("pattern"),
                    "label": item.get("label"),
                    "detail": item.get("detail"),
                }
                for item in result.get("evidence", [])[:20]
            ],
        }
        model = ChatGroq(
            model="openai/gpt-oss-120b",
            api_key=os.getenv("GROQ_API_KEY"),
            temperature=0,
        )
        response = model.invoke(
            [
                SystemMessage(content=(
                    "Explain the deterministic prompt-injection firewall findings for a security analyst. "
                    "Do not change labels or invent evidence; only describe the supplied findings."
                )),
                HumanMessage(content=str(summary)[:8000]),
            ]
        )
        content = response.content if isinstance(response.content, str) else str(response.content)
        return content.strip()[:1200] or None
    except Exception:
        return None
