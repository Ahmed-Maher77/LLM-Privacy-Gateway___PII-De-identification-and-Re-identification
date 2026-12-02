# CDP evidence map

This repository covers part C only.

| Part ID | Status | Evidence | Commands / report |
| --- | --- | --- | --- |
| S37-P1 | Complete: profiled the real 05 gateway pipeline for 30 measured runs using local Ollama `llama3.2:latest`; report includes per-stage p50/p95 and identifies the bottleneck. | [Parent-repo profiler](../profiling/profile_pipeline.py), [measured report](../profiling/s37-p1-report.md), [README stage profiling](../README.md#stage-profiling-s37-p1). | Exact model/environment command and machine note are recorded in the report. Percentile aggregation tests: `profiling/.venv/Scripts/python.exe -m unittest discover -s profiling -p "test_*.py" -v` — 3 passed. |

The profiler imports the checked-out 05 submodule from the parent repository;
it does not edit or commit submodule content or pointers. Both the Qwen detector
and downstream LLM were configured through `GATEWAY_*` environment variables
to use local Ollama at `http://127.0.0.1:11434` with `llama3.2:latest`. No
deterministic model stub was used.

The measured p50 bottleneck is `detect.qwen` (124.518331 s; p95 152.847101 s).
`llm.invoke` is next (p50 57.686586 s; p95 68.953331 s). The report has 30
observations for every listed stage and records CPU-only hardware detection.

## Verification

- Profiler unit tests: 3 passed.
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
