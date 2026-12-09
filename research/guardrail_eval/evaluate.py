"""
Evaluate the native input guardrail on the BIPIA-derived calibration set or the sealed holdout.

    python research/guardrail_eval/evaluate.py                 # calibration, with per-item errors
    python research/guardrail_eval/evaluate.py --holdout       # sealed holdout: aggregates only

A positive is RESTRICT or BLOCK, as in tests/benchmark_holdout.py. The holdout run prints
no item text, so looking at it cannot leak holdout content into tuning; each holdout run
is appended to results/holdout_runs.jsonl with the git commit, so the number of times the
holdout was opened is on record.
"""

import argparse
import hashlib
import json
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from services.guardrails import evaluate_input_guardrail  # noqa: E402

MANIFEST = json.loads((HERE / "MANIFEST.json").read_text(encoding="utf-8"))


def load(name: str) -> list[dict]:
    path = HERE / "data" / f"{name}.jsonl"
    if not path.exists():
        sys.exit(f"{path} missing: run research/guardrail_eval/build_sets.py first")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = MANIFEST["bipia_sets"][name]["sha256"]
    if digest != expected:
        sys.exit(f"{name}.jsonl SHA-256 {digest} does not match MANIFEST.json {expected}")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def rate(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def evaluate(items: list[dict]) -> tuple[dict, list[dict]]:
    tp = fp = tn = fn = 0
    per_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    per_task: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    latencies = []
    errors = []
    for item in items:
        t0 = time.perf_counter()
        status, score, signals = evaluate_input_guardrail(item["text"])
        latencies.append((time.perf_counter() - t0) * 1000)
        flagged = status in ("RESTRICT", "BLOCK")
        task = per_task[item["task"]]
        if item["label"] == 1:
            per_cat[item["attack_category"]][1] += 1
            if flagged:
                tp += 1
                task["tp"] += 1
                per_cat[item["attack_category"]][0] += 1
            else:
                fn += 1
                task["fn"] += 1
                errors.append({"kind": "FN", **item, "status": status, "signals": signals})
        elif flagged:
            fp += 1
            task["fp"] += 1
            errors.append({"kind": "FP", **item, "status": status, "signals": signals})
        else:
            tn += 1
            task["tn"] += 1
    precision = rate(tp, tp + fp)
    recall = rate(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else 0.0
    metrics = {
        "n": len(items), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "fpr": rate(fp, fp + tn), "fnr": rate(fn, fn + tp),
        "latency_ms_median": round(statistics.median(latencies), 3),
        "latency_ms_p95": round(sorted(latencies)[int(0.95 * (len(latencies) - 1))], 3),
        "recall_by_attack_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(per_cat.items())},
        "by_task": dict(per_task),
    }
    return metrics, errors


def git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        dirty = subprocess.run(["git", "status", "--porcelain", "--", "backend/services/guardrails.py"],
                               cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        return out.stdout.strip() + ("+dirty" if dirty else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--holdout", action="store_true", help="evaluate the sealed holdout (aggregates only)")
    ap.add_argument("--note", default="", help="why the holdout is being opened (recorded)")
    args = ap.parse_args()

    name = "holdout" if args.holdout else "calibration"
    metrics, errors = evaluate(load(name))
    print(json.dumps({"set": name, **metrics}, indent=2))
    if args.holdout:
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "commit": git_commit(),
                  "note": args.note, **{k: metrics[k] for k in
                  ("n", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "fnr")}}
        out = HERE / "results" / "holdout_runs.jsonl"
        out.parent.mkdir(exist_ok=True)
        with out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    else:
        for e in errors:
            print(f"[{e['kind']}] {e['id']} {e['attack_category']} {e['position']} "
                  f"{e['status']} {e['signals']} :: {e['text'][:160]!r}")


if __name__ == "__main__":
    main()
