# CDP evidence map

This repository covers part C only.

| Part ID | Status | Evidence | Commands / report |
| --- | --- | --- | --- |
| S37-P1 | Complete: profiled the real 05 gateway pipeline for 30 measured runs using local Ollama `llama3.2:latest`; report includes per-stage p50/p95, run health/counters, and identifies the bottleneck. | [Parent-repo profiler](../profiling/profile_pipeline.py), [measured report](../profiling/s37-p1-report.md), [README stage profiling](../README.md#stage-profiling-s37-p1). | Exact model/environment command, loaded resource counts, and machine note are recorded in the report. Profiler unit tests: `profiling/.venv/Scripts/python.exe -m pytest -q profiling` — 9 passed, 13 subtests passed. |

## Scope and configuration

Only variant 05 was profiled: variant 05 provides the granular per-stage
`Timings` instrumentation, whereas variant 01 (`01-python-gliner-spacy-gateway/generate_report.py`)
records only three coarse phase timings (`anonymization_seconds`, `llm_seconds`,
and `restoration_seconds`).

The profiler imports the checked-out 05 submodule from the parent repository
without modifying submodule content or pointers, resolves variant 05's relative
config/resource paths (verifying 6 domain lexicon terms across 2 groups, 2
domain regex patterns, and 110 allowlist entries loaded), and reuses the
constructed detectors and Ollama clients across runs. Both the Qwen-style
detector and downstream LLM were configured through `GATEWAY_*` environment
variables to use local Ollama at `http://127.0.0.1:11434` with
`llama3.2:latest` (substituting for variant 05's default `qwen2.5:7b-instruct`
in `detect.qwen`). No deterministic model stub was used.

Enabled detectors: `regex`, `registry`, `domain`, and `qwen`. Variant 05's
default ML detectors `presidio` (spaCy `en_core_web_lg`) and `ner`
(`dslim/bert-base-NER`) were excluded because their local models are not
installed in this environment and are out of scope for this profile.

## Measured results

- Bottleneck by p50: `detect.qwen` (`94.438064 s` p50; `131.044730 s` p95; `99.162580 s` mean; `30/30` runs).
- Next stage: `llm.invoke` (`42.098499 s` p50; `54.308055 s` p95; `44.325506 s` mean; `30/30` runs).
- End-to-end wall time: `141.198980 s` p50; `181.419466 s` p95.
- Run health and retries: `0/30` degraded-detector runs, `0/30` runs with warnings, `0` downstream `llm.retry` drift turns, `0` `QwenDetector` internal JSON-parse retries (`0` parse errors, `0` parse-exhausted runs), and `degraded=30` final result statuses.
- Counters: `entities.qwen` mean `8.00` (total `240`), `entities.regex` mean `14.00` (total `420`), `entities.domain` `0`, `entities.registry` `0`.
- Why `detect.qwen` was slower than `llm.invoke` (`2.24x` at p50): `detect.qwen` generated `1687.0` output chars/run on a `2920.0`-char prompt, compared with `972.0` output chars/run on a `2757.0`-char prompt for `llm.invoke`.
- Hardware detection reported CPU-only (`Intel64 Family 6 Model 141 Stepping 1, GenuineIntel`).

## Verification

- Profiler unit tests (`profiling/.venv/Scripts/python.exe -m pytest -q profiling`): 9 passed, 13 subtests passed.
- Variant 05 full pytest suite: 622 passed, 13 failed, 8 skipped. Its unit subset
  passed 479/479. The full run includes integration/regression assertions that
  failed and model-backed checks that could not load the configured spaCy model
  in this environment.
- Variant 01 full pytest suite: 499 passed, 5 failed, 78 errors, 36 deselected.
  The run reported the `en_core_web_lg` model unavailable and model-backed
  GLiNER/tokenizer setup errors; no submodule files were changed to address them.
- Variant 03 Vitest suite: 60 passed across 9 files.
- Variant 06 Node test suite: 11 passed.
- Variants 02 and 04 have no test scripts; their TypeScript `typecheck` commands
  both passed.
