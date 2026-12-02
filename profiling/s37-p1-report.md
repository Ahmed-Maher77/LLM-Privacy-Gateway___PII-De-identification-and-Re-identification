# S37-P1 stage profiling

Generated at (UTC): 2026-12-02T20:51:53.824671+00:00

Provider: `ollama`; downstream LLM `llama3.2:latest` at `http://127.0.0.1:11434`; Qwen-style detector `llama3.2:latest` (substituting for variant 05 default `qwen2.5:7b-instruct`) at `http://127.0.0.1:11434`.
Enabled detectors: `regex`, `registry`, `domain`, `qwen`.
Excluded default detectors: `presidio` (spaCy `en_core_web_lg` model is not installed in this environment (out of scope)), `ner` (`dslim/bert-base-NER` model is not installed in this environment (out of scope)).
Loaded variant 05 resources: domain lexicon 6 terms across 2 groups and 2 regex patterns; allowlist 110 entries; denylist 0 entries.
Gateway reuse: detectors and Ollama clients were constructed once and reused across warmup and measured runs (fresh `Timings` and `MappingStore` per run).
Hardware: CPU only (no CUDA GPU detected); CPU: Intel64 Family 6 Model 141 Stepping 1, GenuineIntel.
Measured runs: 30; warmup runs: 1.
Input: `benchmark/sample.txt` (2132 characters).

Exact command:
```powershell
$env:GATEWAY_DETECTORS_ENABLED='regex,registry,domain'; $env:GATEWAY_LLM_PROVIDER='ollama'; $env:GATEWAY_OLLAMA_MODEL='llama3.2:latest'; $env:GATEWAY_OLLAMA_BASE_URL='http://127.0.0.1:11434'; $env:GATEWAY_QWEN_ENABLED='true'; $env:GATEWAY_QWEN_MODEL='llama3.2:latest'; $env:GATEWAY_QWEN_BASE_URL='http://127.0.0.1:11434'; profiling/.venv/Scripts/python.exe profiling/profile_pipeline.py --runs 30 --warmup 1
```

The gateway's built-in `Timings` records stage durations in seconds. Percentiles and means below cover all measured runs (conditional stages that did not execute in a run are counted as `0.000000 s`).

| Stage | Occurred | p50 (s) | p95 (s) | Mean (s) |
| --- | ---: | ---: | ---: | ---: |
| `aggregate` | 30/30 | 0.000704 | 0.001683 | 0.000846 |
| `build_registry` | 30/30 | 0.000020 | 0.000059 | 0.000025 |
| `consistency` | 30/30 | 0.002073 | 0.004402 | 0.002428 |
| `detect.domain` | 30/30 | 0.000424 | 0.001048 | 0.000562 |
| `detect.qwen` | 30/30 | 94.438064 | 131.044730 | 99.162580 |
| `detect.regex` | 30/30 | 0.003183 | 0.008030 | 0.003912 |
| `detect.registry` | 30/30 | 0.000003 | 0.000009 | 0.000004 |
| `injection_guard` | 30/30 | 0.000043 | 0.000084 | 0.000081 |
| `llm.invoke` | 30/30 | 42.098499 | 54.308055 | 44.325506 |
| `normalize` | 30/30 | 0.001672 | 0.003178 | 0.001805 |
| `parse_transcript` | 30/30 | 0.000573 | 0.001158 | 0.000684 |
| `policy` | 30/30 | 0.000129 | 0.000267 | 0.000153 |
| `pseudonymize` | 30/30 | 0.000645 | 0.001168 | 0.000665 |
| `scan.output` | 30/30 | 0.002267 | 0.003580 | 0.002308 |
| `scan.pre_send` | 30/30 | 0.003657 | 0.007127 | 0.004006 |

Bottleneck by p50: `detect.qwen` (94.438064 s).
End-to-end wall time p50: 141.198980 s; p95: 181.419466 s.

## Run health, retries, and counters

- Result statuses: `degraded`=30.
- Degraded-detector runs: 0/30.
- Runs with warnings: 0/30.
- Downstream `llm.retry` drift turns: 0 across 0/30 runs.
- `QwenDetector` internal JSON-parse retries: 0 across 0/30 runs (0 parse errors; 0 parse-exhausted runs).

| Counter | Mean / run | p50 | Min | Max | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| `entities.domain` | 0.00 | 0.0 | 0 | 0 | 0 |
| `entities.qwen` | 8.00 | 8.0 | 8 | 8 | 240 |
| `entities.regex` | 14.00 | 14.0 | 14 | 14 | 420 |
| `entities.registry` | 0.00 | 0.0 | 0 | 0 | 0 |

Why `detect.qwen` vs `llm.invoke` differed: `detect.qwen` p50 was 94.438064 s compared with `llm.invoke` p50 42.098499 s (2.24x). Recorded counters show 1.00 Ollama calls/run for `detect.qwen`, 0 internal parse retries (0 parse errors, 0 parse-exhausted runs), and 8.00 grounded `entities.qwen` per run; `llm.invoke` made 1.00 call/run (plus 0 drift `llm.retry` calls). On these numbers, `detect.qwen` generated more output characters per run (1687.0 chars/run, 1687.0 chars/call) than `llm.invoke` (972.0 chars/run); and `detect.qwen` received a larger prompt per call (2920.0 chars vs 2757.0 chars for `llm.invoke`).
