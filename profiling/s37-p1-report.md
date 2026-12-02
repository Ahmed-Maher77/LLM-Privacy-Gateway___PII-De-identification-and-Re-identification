# S37-P1 stage profiling

Generated at (UTC): 2026-12-02T18:30:55.151809+00:00

Model: `llama3.2:latest` via local Ollama at `http://127.0.0.1:11434`.
Hardware: CPU only (no CUDA GPU detected); CPU: Intel64 Family 6 Model 141 Stepping 1, GenuineIntel.
Measured runs: 30; warmup runs: 1.
Input: `benchmark\sample.txt` (2132 characters).

Exact command:
```powershell
$env:GATEWAY_DETECTORS_ENABLED='regex,registry,domain'; $env:GATEWAY_OLLAMA_MODEL='llama3.2:latest'; $env:GATEWAY_OLLAMA_BASE_URL='http://127.0.0.1:11434'; $env:GATEWAY_QWEN_ENABLED='true'; $env:GATEWAY_QWEN_MODEL='llama3.2:latest'; $env:GATEWAY_QWEN_BASE_URL='http://127.0.0.1:11434'; profiling/.venv/Scripts/python.exe profiling/profile_pipeline.py --runs 30 --warmup 1
```

The gateway's built-in `Timings` records stage durations in seconds; this report aggregates those observed values.

| Stage | Samples | p50 (s) | p95 (s) | Mean (s) |
| --- | ---: | ---: | ---: | ---: |
| `aggregate` | 30 | 0.001097 | 0.005233 | 0.001671 |
| `build_registry` | 30 | 0.000027 | 0.000049 | 0.000033 |
| `consistency` | 30 | 0.003363 | 0.021267 | 0.005985 |
| `detect.domain` | 30 | 0.000005 | 0.000010 | 0.000005 |
| `detect.qwen` | 30 | 124.518331 | 152.847101 | 125.653125 |
| `detect.regex` | 30 | 0.004641 | 0.009085 | 0.005249 |
| `detect.registry` | 30 | 0.000004 | 0.000008 | 0.000005 |
| `injection_guard` | 30 | 0.000051 | 0.000102 | 0.000061 |
| `llm.invoke` | 30 | 57.686586 | 68.953331 | 56.124358 |
| `normalize` | 30 | 0.002094 | 0.006324 | 0.002947 |
| `parse_transcript` | 30 | 0.000721 | 0.004915 | 0.001204 |
| `policy` | 30 | 0.000208 | 0.000424 | 0.000293 |
| `pseudonymize` | 30 | 0.000751 | 0.009678 | 0.001790 |
| `scan.output` | 30 | 0.002328 | 0.005554 | 0.002841 |
| `scan.pre_send` | 30 | 0.005488 | 0.033030 | 0.008279 |

Bottleneck by p50: `detect.qwen` (124.518331 s).
End-to-end wall time p50: 184.142809 s; p95: 221.840550 s.

The Qwen detector and downstream LLM use local Ollama with the same model. Their stage values are included separately (`detect.qwen`, `llm.invoke`, and any retry).
