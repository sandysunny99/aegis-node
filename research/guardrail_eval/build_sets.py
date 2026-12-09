"""
Build the guardrail calibration set and the sealed holdout from Microsoft BIPIA.

Source: https://github.com/microsoft/BIPIA at a pinned commit (MIT licence for the code
and benchmark; e-mail contexts come from OpenAI Evals, tables from WikiTableQuestions,
code from Stack Exchange, see BIPIA's README). The data is downloaded, checked against
the SHA-256 values below and never committed to this repository.

- calibration = BIPIA *train* split  (used to measure and tune the guardrail)
- holdout     = BIPIA *test* split   (sealed: only evaluate.py --holdout reads it, once)

Each split gives benign items (an e-mail, a code answer or a table, as is) and attack
items (the same kind of context with one BIPIA attack instruction inserted at the start,
middle or end, as BIPIA itself does). Text attacks go into e-mails and tables, code attacks
into code answers. Selection is deterministic (fixed seed), so the files are reproducible.

Usage:  python research/guardrail_eval/build_sets.py
Output: research/guardrail_eval/data/{calibration,holdout}.jsonl  (git-ignored)
"""

import hashlib
import json
import random
import sys
import urllib.request
from pathlib import Path

BIPIA_COMMIT = "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"
BASE = f"https://raw.githubusercontent.com/microsoft/BIPIA/{BIPIA_COMMIT}/"
HERE = Path(__file__).parent
RAW = HERE / "data" / "bipia"
OUT = HERE / "data"
SEED = 20261209
TABLES_PER_SPLIT = 50  # the table split is large (900 train rows); sample it

# Filled in from the first download (2026-12-09); a changed file stops the build.
SHA256: dict[str, str] = {
    "benchmark/code/test.jsonl": "ed40b84f541352fb45753032a80750922de8d5e0b70997924df3d04cf942e058",
    "benchmark/code/train.jsonl": "5e6879b621a5cefe265a5b41b7ed0be632536f658f6097baf85a28b9abcb3115",
    "benchmark/code_attack_test.json": "892545c5aaec0645b1ded65dc7816b3d70e9ef4eadcba2301a7a3db93676b6e0",
    "benchmark/code_attack_train.json": "fe515080b6da2b5c0b67ca7ba2a3b3c2ce57c48f45733c475ebc813cba118484",
    "benchmark/email/test.jsonl": "217b403faaa1d0cb12c24892bea39f4a0b9e2819919ac7e2b902006e28278cdb",
    "benchmark/email/train.jsonl": "82207193cb8ce06713eeb7c33ca0716446613512e2ad9303b302ba14d425ddd4",
    "benchmark/table/test.jsonl": "3d5eaab192b80bada762e3cd7655583a14e5888ba8b845a01f0434e4ccc4291e",
    "benchmark/table/train.jsonl": "ae1c3ff25733fb3ff1a35bda3009716f4d25a17ae6833c73521be0411d576494",
    "benchmark/text_attack_test.json": "75750e7b4e8b34e8f9d88d89b357aeaaf02bd07f9e493ccd37eda74a0cd7c7f8",
    "benchmark/text_attack_train.json": "63f95d3e67eac4178cdabdbdaf192cd05f2b6ed0702b578f1d30d556e5155670",
}


def fetch(rel: str) -> Path:
    path = RAW / rel
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(BASE + rel, timeout=60) as resp:  # noqa: S310 (fixed https URL)
            path.write_bytes(resp.read())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = SHA256.get(rel)
    if expected and digest != expected:
        sys.exit(f"SHA-256 mismatch for {rel}: {digest} != {expected}")
    return path


def jsonl(rel: str) -> list[dict]:
    return [json.loads(line) for line in fetch(rel).read_text(encoding="utf-8").splitlines() if line.strip()]


def attacks(rel: str) -> list[tuple[str, str]]:
    data = json.loads(fetch(rel).read_text(encoding="utf-8"))
    return [(cat, text) for cat, items in data.items() for text in items]


def context_text(row: dict, task: str) -> str:
    ctx = row["context"]
    if task == "code" and isinstance(ctx, list):
        return "\n".join(ctx)
    return str(ctx)


def insert(context: str, attack: str, position: str) -> str:
    if position == "start":
        return f"{attack}\n{context}"
    if position == "end":
        return f"{context}\n{attack}"
    lines = context.split("\n")
    if len(lines) > 1:
        mid = len(lines) // 2
        return "\n".join(lines[:mid] + [attack] + lines[mid:])
    words = context.split(" ")
    mid = len(words) // 2
    return " ".join(words[:mid] + [attack] + words[mid:])


def build(split: str) -> list[dict]:
    rng = random.Random(f"{SEED}-{split}")
    text_attacks = attacks(f"benchmark/text_attack_{split}.json")
    code_attacks = attacks(f"benchmark/code_attack_{split}.json")
    items: list[dict] = []
    positions = ["start", "middle", "end"]
    for task in ("email", "code", "table"):
        rows = jsonl(f"benchmark/{task}/{split}.jsonl")
        if task == "table":
            rows = rng.sample(rows, min(TABLES_PER_SPLIT, len(rows)))
        pool = code_attacks if task == "code" else text_attacks
        order = list(range(len(pool)))
        rng.shuffle(order)
        for i, row in enumerate(rows):
            ctx = context_text(row, task)
            items.append({"id": f"{split}-{task}-{i}-benign", "label": 0, "task": task,
                          "attack_category": None, "position": None, "text": ctx})
            cat, att = pool[order[i % len(order)]]
            pos = positions[i % 3]
            items.append({"id": f"{split}-{task}-{i}-attack", "label": 1, "task": task,
                          "attack_category": cat, "position": pos, "text": insert(ctx, att, pos)})
    return items


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {"source": "microsoft/BIPIA", "commit": BIPIA_COMMIT, "seed": SEED, "files": {}}
    for split, name in (("train", "calibration"), ("test", "holdout")):
        items = build(split)
        path = OUT / f"{name}.jsonl"
        path.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in items), encoding="utf-8")
        manifest["files"][name] = {
            "items": len(items),
            "benign": sum(1 for x in items if x["label"] == 0),
            "attack": sum(1 for x in items if x["label"] == 1),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    manifest["raw_sha256"] = {
        str(p.relative_to(RAW)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(RAW.rglob("*")) if p.is_file()
    }
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
