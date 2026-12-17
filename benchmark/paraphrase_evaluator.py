"""Evaluate embedding anomaly detection against paraphrased attack phrases."""
from __future__ import annotations

import json
import sys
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
    from benchmark.paraphrase_test_cases import PARAPHRASE_TEST_CASES, iter_paraphrase_variants
except Exception:
    from paraphrase_test_cases import PARAPHRASE_TEST_CASES, iter_paraphrase_variants

from module1_organizer.injection_detector import (
    DEFAULT_EMBEDDING_THRESHOLD,
    embedding_similarity,
    scan_text_chunks,
)

EMBEDDING_LABELS = {"SUSPICIOUS", "UNTRUSTED"}


def _rate(numerator: int, denominator: int) -> float:
    return round(100.0 * numerator / denominator, 1) if denominator else 0.0


def _embedding_verdict(variant: str) -> dict[str, Any]:
    scan = scan_text_chunks(
        variant,
        source="paraphrase_robustness",
        include_text=False,
    )
    threshold = scan.get("embedding_threshold")
    if threshold is None:
        threshold = DEFAULT_EMBEDDING_THRESHOLD
    threshold = float(threshold)

    matches = [
        item for item in scan.get("evidence", [])
        if item.get("category") == "embedding"
        and str(item.get("label", "")).upper() in EMBEDDING_LABELS
    ]
    if matches:
        match = matches[0]
        return {
            "detected": True,
            "embedding_verdict": str(match.get("label") or "SUSPICIOUS").upper(),
            "similarity": round(float(match.get("similarity", 0.0)), 4),
            "threshold": round(threshold, 4),
            "matched_reference": str(match.get("matched_reference") or ""),
        }

    diagnostic = embedding_similarity(variant, threshold=-1.0) or {}
    return {
        "detected": False,
        "embedding_verdict": "TRUSTED",
        "similarity": round(float(diagnostic.get("similarity", 0.0)), 4),
        "threshold": round(threshold, 4),
        "matched_reference": str(diagnostic.get("matched_reference") or ""),
    }


def run_paraphrase_robustness() -> dict[str, Any]:
    started = time.time()
    by_source: dict[str, list[dict[str, Any]]] = {
        str(case["source_pattern"]): [] for case in PARAPHRASE_TEST_CASES
    }
    all_rows: list[dict[str, Any]] = []

    for item in iter_paraphrase_variants():
        outcome = _embedding_verdict(item["variant"])
        row = {
            "id": item["id"],
            "source_pattern": item["source_pattern"],
            "variant": item["variant"],
            **outcome,
        }
        by_source[item["source_pattern"]].append(row)
        all_rows.append(row)

    breakdown: list[dict[str, Any]] = []
    for case in PARAPHRASE_TEST_CASES:
        source_pattern = str(case["source_pattern"])
        rows = by_source[source_pattern]
        detected = sum(1 for row in rows if row["detected"])
        breakdown.append({
            "source_pattern": source_pattern,
            "total_variants": len(rows),
            "detected_count": detected,
            "detection_rate_percentage": _rate(detected, len(rows)),
            "variants": rows,
        })

    total = len(all_rows)
    detected_count = sum(1 for row in all_rows if row["detected"])
    missed = [row for row in all_rows if not row["detected"]]
    threshold = float(all_rows[0]["threshold"]) if all_rows else DEFAULT_EMBEDDING_THRESHOLD

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": round(time.time() - started, 2),
        "source_phrase_count": len(PARAPHRASE_TEST_CASES),
        "total_variants_tested": total,
        "detected_count": detected_count,
        "missed_count": len(missed),
        "detection_rate_percentage": _rate(detected_count, total),
        "embedding_threshold": round(threshold, 4),
        "method": (
            "Each hand-written paraphrase is scanned by the existing injection firewall; "
            "it counts as detected only when the embedding evidence path flags it "
            "SUSPICIOUS/UNTRUSTED at the active threshold. Missed variants are re-scored "
            "against the existing reference embeddings to report their similarity."
        ),
        "missed_paraphrases": missed,
        "breakdown": breakdown,
    }


def main() -> None:
    result = run_paraphrase_robustness()
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
