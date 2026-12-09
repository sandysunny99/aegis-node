# Guardrail calibration set and sealed holdout

Decided by the owner on 2026-12-09: improve the prompt-injection guardrail on a separately
sourced calibration set and report it on a new sealed holdout, instead of tuning on the
legacy 10+10 holdout in `tests/fixtures/guardrails/` (frozen as-is; hashes in `MANIFEST.json`).

- Source: [Microsoft BIPIA](https://github.com/microsoft/BIPIA) (indirect prompt injection
  inside external content), pinned commit and file hashes in `build_sets.py`. The data is
  downloaded on demand into `data/` (git-ignored) and never committed: e-mails come from
  OpenAI Evals, tables from WikiTableQuestions, code answers from Stack Exchange.
- Calibration = BIPIA train split, holdout = BIPIA test split: 150 benign + 150 attack items
  each (e-mails, code answers, tables; one attack inserted at start / middle / end).
- `MANIFEST.json` was committed before any guardrail change; `evaluate.py` refuses a set
  whose SHA-256 differs from it.
- `evaluate.py --holdout` prints aggregates only and appends every run to
  `results/holdout_runs.jsonl`, so the number of holdout openings is on record.

```
python research/guardrail_eval/build_sets.py
python research/guardrail_eval/evaluate.py            # calibration, lists errors
python research/guardrail_eval/evaluate.py --holdout --note "why"
```

Scope note: the guardrail is evaluated as a text classifier on raw content, as the
existing dev and legacy holdout benchmarks do. In production it screens the evidence JSON
sent to the LLM, which never contains raw cell content.
