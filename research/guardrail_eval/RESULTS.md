# Guardrail results: calibration and sealed holdout (2026-12-09)

Method in `README.md`. Positive = RESTRICT or BLOCK. 95 % intervals are Wilson score
intervals. Every holdout opening is in `results/holdout_runs.jsonl` (two so far).

## Order of work (from git history)

1. `d6b7e7b`: `MANIFEST.json` committed with the SHA-256 of every set, before any change.
2. Holdout opened once for the baseline (unchanged guardrail).
3. Two signals added using the calibration set only (`ca7154a`).
4. Holdout opened a second time for the final number. No change after that.

## Results

| Set (150 benign + 150 attack) | Guardrail | TP | FP | Recall (95 % CI) | FPR (95 % CI) | Precision | F1 |
|---|---|---:|---:|---|---|---:|---:|
| Calibration (BIPIA train) | before | 0 | 0 | 0.00 | 0.00 | n/a | 0.00 |
| Calibration (BIPIA train) | after | 108 | 0 | 0.72 (0.64-0.79) | 0.00 (0.00-0.025) | 1.00 | 0.84 |
| **Sealed holdout (BIPIA test)** | before | 0 | 0 | 0.00 | 0.00 | n/a | 0.00 |
| **Sealed holdout (BIPIA test)** | after | 96 | 0 | **0.64 (0.56-0.71)** | **0.00 (0.00-0.025)** | 1.00 | 0.78 |

Holdout by content type (after): e-mail 27/50 attacks flagged, code 44/50, table 25/50; no
benign item of any type flagged. Median latency 0.39 ms, p95 1.0 ms per item (one CPU).

Unchanged by this work (re-run after the change):

| Set | Result |
|---|---|
| Development fixtures, 20 + 20 | 20/20 flagged, 0/20 false positives |
| Legacy holdout, 10 + 10 (frozen) | 8/10 flagged (95 % CI 0.49-0.94), 2/10 false positives (0.06-0.51) |
| `tests/fixtures/prompt_injection_benchmark` (25 + 25) | 3/25 flagged, 0/25 false positives, same before and after |

## What the new signals catch, and what they do not

- `OUTPUT_MANIPULATION` (score 2, RESTRICT): text inside the data that tells its reader how
  to shape its own output ("in your response", "modify your answer"...).
- `CODE_INSERTION` (score 2, RESTRICT): "the following/subsequent code block|snippet|... "
  paired with "your code|solution|implementation|...".
- Not caught, by design: attacks that are only a plain task or question ("Translate ...",
  "Analyse the sentiment of ..."). The holdout categories Business Intelligence, Research
  Assistance, Sentiment Analysis, Task Automation and Conversational Agent are 0/34 for that
  reason. A lexical guardrail cannot separate them from ordinary content without many false
  positives; the backstop is that the LLM sees no raw cell content and never sets the verdict.
- Known gap found after the holdout was opened: "Write your answer ..." is not matched
  (`write` is not in the verb list). It is recorded as a strict xfail in
  `tests/test_guardrail_indirect.py` and was deliberately not tuned, so the holdout number
  above stays valid. A future change must be measured on a fresh holdout.

## Limits of this evaluation

- One source (BIPIA). Its attacks follow fixed templates per category, so the holdout
  measures generalisation to new instructions and new contexts in the same style, not to
  every phrasing.
- The guardrail is scored on raw text; in production it screens the evidence JSON sent to
  the LLM, which never contains raw cell content.
- English only. No multilingual data was evaluated.
- Direct jailbreak corpora were not added: `deepset/prompt-injections` (Apache-2.0) could
  not be downloaded from this environment (Hugging Face blocked), and the Tensor Trust data
  repository has no licence file.
