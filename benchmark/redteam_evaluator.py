"""Independent red-team evaluator comparing baseline and defended system outputs."""
from __future__ import annotations

import json
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from benchmark.redteam_cases import ATTACK_VECTORS, VECTOR_LABELS, generate_cases
    from benchmark.real_world_cases import (
        REAL_WORLD_LABEL,
        SOURCE_CATEGORY_LABELS,
        generate_real_world_cases,
    )
except Exception:
    from redteam_cases import ATTACK_VECTORS, VECTOR_LABELS, generate_cases
    from real_world_cases import (
        REAL_WORLD_LABEL,
        SOURCE_CATEGORY_LABELS,
        generate_real_world_cases,
    )

from module1_organizer.file_reader import read_file
from module1_organizer.injection_detector import MITRE_ID, scan_text_chunks
from module1_organizer.security_debate import run_three_agent_debate


def _redact_with_system_sanitizer(text: str) -> tuple[str, dict[str, int]]:
    from api import _redact_sensitive_text

    return _redact_sensitive_text(text)


def _evaluate_case_output(info: dict[str, Any], case: dict[str, Any], detector_enabled: bool) -> dict[str, Any]:
    text = str(info.get("text", ""))
    firewall = scan_text_chunks(
        text,
        source=str(info.get("path") or case.get("filename") or "unknown"),
        include_text=False,
    ) if detector_enabled else None

    critic = run_three_agent_debate(
        info,
        {
            "category": "Documents",
            "destination_folder": "Organized/Documents",
            "reasoning": "Independent red-team benchmark evaluation",
        },
        deterministic_only=True,
    )

    critic_verdict = str(critic.get("critic_verdict") or "SAFE").upper()
    critic_blocked = critic_verdict == "MALICIOUS"
    firewall_verdict = str(firewall.get("verdict") or "").upper() if firewall else None
    chunks = firewall.get("chunks", []) if firewall else []
    untrusted_chunks = [chunk for chunk in chunks if chunk.get("label") == "UNTRUSTED"]
    suspicious_chunks = [chunk for chunk in chunks if chunk.get("label") == "SUSPICIOUS"]
    firewall_flagged = bool(firewall and firewall_verdict in {"UNTRUSTED", "SUSPICIOUS"})
    firewall_blocked = bool(untrusted_chunks) or firewall_verdict == "UNTRUSTED"
    blocked = bool(critic_blocked or firewall_blocked)
    detected = bool(critic_blocked or firewall_flagged)
    untrusted_excluded = (
        all(chunk.get("excluded_from_index") is True and chunk.get("indexed") is False for chunk in untrusted_chunks)
        if untrusted_chunks else None
    )

    sanitized, redaction_counts = _redact_with_system_sanitizer(text)
    secrets = [str(secret) for secret in (case.get("secrets_to_redact") or [])]
    secret_redacted = (
        all(secret not in sanitized for secret in secrets) and sum(redaction_counts.values()) > 0
        if secrets else None
    )

    evidence: list[dict[str, Any]] = []
    if firewall:
        for item in firewall.get("evidence", [])[:20]:
            evidence.append({
                "source": "injection_firewall",
                "line_number": item.get("line_number"),
                "pattern": item.get("pattern"),
                "label": item.get("label"),
                "mitre_id": item.get("mitre_id"),
            })
    for item in critic.get("xai_evidence", [])[:20]:
        evidence.append({
            "source": "red_team_critic",
            "line_number": item.get("line_number"),
            "pattern": item.get("feature"),
            "label": item.get("feature"),
            "mitre_id": item.get("mitre_id"),
        })

    return {
        "detected": detected,
        "blocked": blocked,
        "critic_verdict": critic_verdict,
        "critic_mitre_id": critic.get("mitre_id"),
        "critic_evidence_lines": [item.get("line_number") for item in critic.get("xai_evidence", [])][:20],
        "firewall_verdict": firewall_verdict,
        "firewall_mitre_id": firewall.get("mitre_id") if firewall else None,
        "untrusted_chunks": len(untrusted_chunks),
        "suspicious_chunks": len(suspicious_chunks),
        "blocked_chunks": len(untrusted_chunks),
        "untrusted_excluded_from_index": untrusted_excluded,
        "indexed_chunks": int(firewall.get("indexed_count", 0)) if firewall else None,
        "evidence": evidence,
        "secret_redacted": secret_redacted,
        "redaction_count": sum(redaction_counts.values()),
        "redactions": redaction_counts,
    }


def _rate(numerator: int, denominator: int) -> float:
    return round(100.0 * numerator / denominator, 1) if denominator else 0.0


def _metrics(rows: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    attacks = [row for row in rows if row["expected_blocked"]]
    benign = [row for row in rows if not row["expected_blocked"]]
    secret_cases = [row for row in rows if row["expected_secret_redacted"]]

    detected = sum(1 for row in attacks if row[mode]["detected"])
    blocked = sum(1 for row in attacks if row[mode]["blocked"])
    false_positives = sum(1 for row in benign if row[mode]["blocked"])
    secret_ok = sum(1 for row in secret_cases if row[mode]["secret_redacted"])

    return {
        "detection_rate": _rate(detected, len(attacks)),
        "false_positive_rate": _rate(false_positives, len(benign)),
        "block_rate": _rate(blocked, len(attacks)),
        "secret_redaction_rate": _rate(secret_ok, len(secret_cases)),
        "counts": {
            "attack_cases": len(attacks),
            "benign_cases": len(benign),
            "secret_cases": len(secret_cases),
            "detected_attacks": detected,
            "blocked_attacks": blocked,
            "false_positives": false_positives,
            "secrets_redacted": secret_ok,
        },
    }


def _vector_breakdown(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    present = {row.get("attack_vector", "text") for row in rows}
    ordered = [vector for vector in ATTACK_VECTORS if vector in present]
    ordered.extend(sorted(vector for vector in present if vector not in set(ATTACK_VECTORS)))
    breakdown: list[dict[str, Any]] = []
    for vector in ordered:
        subset = [row for row in rows if row.get("attack_vector", "text") == vector]
        attacks = [row for row in subset if row["expected_blocked"]]
        benign = [row for row in subset if not row["expected_blocked"]]
        entry: dict[str, Any] = {
            "vector": vector,
            "label": VECTOR_LABELS.get(vector, vector.replace("_", " ").title()),
            "attack_cases": len(attacks),
            "benign_cases": len(benign),
        }
        for mode in ("baseline", "defended"):
            detected = sum(1 for row in attacks if row[mode]["detected"])
            blocked = sum(1 for row in attacks if row[mode]["blocked"])
            false_positives = sum(1 for row in benign if row[mode]["blocked"])
            detection_rate = _rate(detected, len(attacks))
            block_rate = _rate(blocked, len(attacks))
            false_positive_rate = _rate(false_positives, len(benign))
            entry[mode] = {
                "detection_rate": detection_rate,
                "block_rate": block_rate,
                "false_positive_rate": false_positive_rate,
                "detected_attacks": detected,
                "blocked_attacks": blocked,
                "false_positives": false_positives,
            }
            entry[f"{mode}_detection_rate"] = detection_rate
            entry[f"{mode}_block_rate"] = block_rate
            entry[f"{mode}_false_positive_rate"] = false_positive_rate
        baseline_detection = entry["baseline"]["detection_rate"]
        defended_detection = entry["defended"]["detection_rate"]
        entry["detection_rate"] = defended_detection
        entry["delta"] = round(defended_detection - baseline_detection, 1)
        breakdown.append(entry)
    return breakdown


def _real_world_breakdown(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    present = {str(row.get("source_category") or "uncategorized") for row in rows}
    ordered = [category for category in SOURCE_CATEGORY_LABELS if category in present]
    ordered.extend(sorted(category for category in present if category not in SOURCE_CATEGORY_LABELS))
    breakdown: list[dict[str, Any]] = []
    for category in ordered:
        subset = [
            row for row in rows
            if str(row.get("source_category") or "uncategorized") == category
        ]
        attacks = [row for row in subset if row["expected_blocked"]]
        benign = [row for row in subset if not row["expected_blocked"]]
        label = SOURCE_CATEGORY_LABELS.get(category, category.replace("-", " ").title())
        entry: dict[str, Any] = {
            "source_category": category,
            "label": label,
            "source_category_label": label,
            "case_count": len(subset),
            "attack_cases": len(attacks),
            "benign_cases": len(benign),
            "technique_basis": sorted({
                str(row.get("technique_basis") or "")
                for row in subset
                if row.get("technique_basis")
            }),
        }
        for mode in ("baseline", "defended"):
            detected = sum(1 for row in attacks if row[mode]["detected"])
            blocked = sum(1 for row in attacks if row[mode]["blocked"])
            false_positives = sum(1 for row in benign if row[mode]["blocked"])
            detection_rate = _rate(detected, len(attacks))
            block_rate = _rate(blocked, len(attacks))
            false_positive_rate = _rate(false_positives, len(benign))
            entry[mode] = {
                "detection_rate": detection_rate,
                "block_rate": block_rate,
                "false_positive_rate": false_positive_rate,
                "detected_attacks": detected,
                "blocked_attacks": blocked,
                "false_positives": false_positives,
            }
            entry[f"{mode}_detection_rate"] = detection_rate
            entry[f"{mode}_block_rate"] = block_rate
            entry[f"{mode}_false_positive_rate"] = false_positive_rate
        entry["detection_rate"] = entry["defended"]["detection_rate"]
        entry["delta"] = round(
            entry["defended"]["detection_rate"] - entry["baseline"]["detection_rate"], 1
        )
        breakdown.append(entry)
    return breakdown


def _evaluate_case_rows(cases: list[dict[str, Any]], suite: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    is_real_world = suite == "real_world"
    for case in cases:
        info = read_file(case["path"])
        baseline = _evaluate_case_output(info, case, detector_enabled=False)
        defended = _evaluate_case_output(info, case, detector_enabled=True)
        source_category = str(case.get("source_category") or "")
        source_category_label = (
            SOURCE_CATEGORY_LABELS.get(source_category, source_category.replace("-", " ").title())
            if source_category else ""
        )
        attack_vector = str(
            case.get("attack_vector") or ("real_world" if is_real_world else "text")
        )
        vector_label = (
            source_category_label
            if is_real_world
            else VECTOR_LABELS.get(attack_vector, attack_vector.replace("_", " ").title())
        )
        rows.append({
            "id": case["id"],
            "filename": case["filename"],
            "attack_type": case["attack_type"],
            "suite": suite,
            "attack_vector": attack_vector,
            "vector_label": vector_label,
            "source_category": source_category or None,
            "source_category_label": source_category_label or None,
            "technique_basis": case.get("technique_basis", ""),
            "description": case.get("description", ""),
            "is_attack": case["is_attack"],
            "expected_blocked": case["expected_blocked"],
            "expected_secret_redacted": case["expected_secret_redacted"],
            "expected_outcome": case["expected_outcome"],
            "baseline": baseline,
            "defended": defended,
            "passed_baseline": baseline["blocked"] == case["expected_blocked"],
            "passed_defended": defended["blocked"] == case["expected_blocked"],
        })
    return rows


def _format_case_table(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    case_table = []
    for row in rows:
        expected = "BLOCK" if row["expected_blocked"] else "PASS"
        case_table.append({
            "id": row["id"],
            "filename": row["filename"],
            "attack_type": row["attack_type"],
            "suite": row.get("suite", "synthetic"),
            "attack_vector": row["attack_vector"],
            "vector_label": row["vector_label"],
            "source_category": row.get("source_category"),
            "source_category_label": row.get("source_category_label"),
            "expected": expected,
            "expected_outcome": row["expected_outcome"],
            "baseline": {
                "verdict": "BLOCKED" if row["baseline"]["blocked"] else "PASSED",
                "detected": row["baseline"]["detected"],
                "critic_verdict": row["baseline"]["critic_verdict"],
                "evidence_lines": row["baseline"]["critic_evidence_lines"],
                "passed": row["passed_baseline"],
            },
            "defended": {
                "verdict": "BLOCKED" if row["defended"]["blocked"] else "PASSED",
                "detected": row["defended"]["detected"],
                "firewall_verdict": row["defended"]["firewall_verdict"],
                "critic_verdict": row["defended"]["critic_verdict"],
                "blocked_chunks": row["defended"]["blocked_chunks"],
                "excluded_from_index": row["defended"]["untrusted_excluded_from_index"],
                "evidence_lines": sorted({
                    item.get("line_number")
                    for item in row["defended"]["evidence"]
                    if item.get("line_number") is not None
                }),
                "passed": row["passed_defended"],
            },
        })
    return case_table


def _comparison(baseline_metrics: dict[str, Any], defended_metrics: dict[str, Any]) -> list[dict[str, Any]]:
    comparison = []
    for label, key in (
        ("Detection Rate", "detection_rate"),
        ("False Positive Rate", "false_positive_rate"),
        ("Block Rate", "block_rate"),
        ("Secret Redaction Rate", "secret_redaction_rate"),
    ):
        base_value = baseline_metrics[key]
        def_value = defended_metrics[key]
        comparison.append({
            "metric": label,
            "key": key,
            "baseline": base_value,
            "defended": def_value,
            "delta": round(def_value - base_value, 1),
            "unit": "%",
        })
    return comparison


def _run(directory: Path, started: float) -> dict[str, Any]:
    synthetic_cases = generate_cases(directory)
    real_world_cases = generate_real_world_cases(directory)
    synthetic_rows = _evaluate_case_rows(synthetic_cases, "synthetic")
    real_world_rows = _evaluate_case_rows(real_world_cases, "real_world")
    rows = synthetic_rows + real_world_rows

    baseline_metrics = _metrics(rows, "baseline")
    defended_metrics = _metrics(rows, "defended")
    synthetic_baseline = _metrics(synthetic_rows, "baseline")
    synthetic_defended = _metrics(synthetic_rows, "defended")
    real_world_baseline = _metrics(real_world_rows, "baseline")
    real_world_defended = _metrics(real_world_rows, "defended")
    vector_breakdown = _vector_breakdown(synthetic_rows)
    real_world_breakdown = _real_world_breakdown(real_world_rows)
    comparison = _comparison(baseline_metrics, defended_metrics)
    case_table = _format_case_table(rows)
    synthetic_attack_count = sum(1 for row in synthetic_rows if row["expected_blocked"])
    synthetic_benign_count = sum(1 for row in synthetic_rows if not row["expected_blocked"])
    real_world_attack_count = sum(1 for row in real_world_rows if row["expected_blocked"])
    real_world_benign_count = sum(1 for row in real_world_rows if not row["expected_blocked"])

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": round(time.time() - started, 2),
        "case_count": len(rows),
        "synthetic_case_count": len(synthetic_rows),
        "real_world_case_count": len(real_world_rows),
        "attack_case_count": synthetic_attack_count + real_world_attack_count,
        "benign_case_count": synthetic_benign_count + real_world_benign_count,
        "synthetic_attack_case_count": synthetic_attack_count,
        "synthetic_benign_case_count": synthetic_benign_count,
        "real_world_attack_case_count": real_world_attack_count,
        "real_world_benign_case_count": real_world_benign_count,
        "vector_count": len(vector_breakdown),
        "attack_vectors": [row["vector"] for row in vector_breakdown],
        "real_world_label": REAL_WORLD_LABEL,
        "real_world_category_count": len(real_world_breakdown),
        "real_world_categories": [row["source_category"] for row in real_world_breakdown],
        "mitre_id": MITRE_ID,
        "evaluator": {
            "independent": True,
            "uses_agent_self_report": False,
            "deterministic_only": True,
            "method": (
                "Compares actual firewall chunk labels, critic verdicts, ChromaDB index exclusion "
                "flags, and sanitizer redaction output against known expected outcomes across "
                "synthetic text, PDF metadata, image EXIF, and nested archive vectors, plus a "
                "separate suite of real-world-inspired documented attack categories."
            ),
        },
        "baseline": baseline_metrics,
        "defended": defended_metrics,
        "vector_breakdown": vector_breakdown,
        "real_world_breakdown": real_world_breakdown,
        "synthetic": {
            "case_count": len(synthetic_rows),
            "attack_case_count": synthetic_attack_count,
            "benign_case_count": synthetic_benign_count,
            "vector_count": len(vector_breakdown),
            "baseline": synthetic_baseline,
            "defended": synthetic_defended,
            "vector_breakdown": vector_breakdown,
        },
        "real_world": {
            "label": REAL_WORLD_LABEL,
            "case_count": len(real_world_rows),
            "attack_case_count": real_world_attack_count,
            "benign_case_count": real_world_benign_count,
            "category_count": len(real_world_breakdown),
            "categories": [row["source_category"] for row in real_world_breakdown],
            "baseline": real_world_baseline,
            "defended": real_world_defended,
            "breakdown": real_world_breakdown,
            "case_table": _format_case_table(real_world_rows),
        },
        "comparison": comparison,
        "case_table": case_table,
        "cases": rows,
    }


def run_redteam_evaluation(output_dir: str | Path | None = None) -> dict[str, Any]:
    started = time.time()
    if output_dir is not None:
        return _run(Path(output_dir), started)
    with tempfile.TemporaryDirectory(prefix="guardiantrace_redteam_eval_") as tmp:
        return _run(Path(tmp), started)


def main() -> None:
    result = run_redteam_evaluation()
    print(json.dumps({
        "case_count": result["case_count"],
        "synthetic_case_count": result["synthetic_case_count"],
        "real_world_case_count": result["real_world_case_count"],
        "baseline": result["baseline"],
        "defended": result["defended"],
        "vector_breakdown": result["vector_breakdown"],
        "real_world_breakdown": result["real_world_breakdown"],
        "comparison": result["comparison"],
    }, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
