"""Profile the checked-out 05 gateway and write a Markdown stage report."""

from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import sys
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VARIANT = ROOT / "05-python-presidio-bert-qwen-gateway"
sys.path.insert(0, str(VARIANT / "src"))


def percentile(values: list[float], quantile: float) -> float:
    """Nearest-rank percentile (1-based rank, rounded up)."""
    if not values:
        raise ValueError("percentile requires at least one value")
    if not 0 < quantile <= 1:
        raise ValueError("quantile must be in (0, 1]")
    ordered = sorted(values)
    return ordered[math.ceil(quantile * len(ordered)) - 1]


def aggregate(samples: dict[str, list[float]]) -> dict[str, dict[str, float | int]]:
    """Summarize observed stage durations in seconds."""
    return {
        name: {
            "n": len(values),
            "p50_seconds": percentile(values, 0.50),
            "p95_seconds": percentile(values, 0.95),
            "mean_seconds": statistics.fmean(values),
        }
        for name, values in sorted(samples.items())
        if values
    }


def hardware_note() -> str:
    cpu = platform.processor() or platform.machine()
    try:
        import torch

        if torch.cuda.is_available():
            return f"GPU detected: {torch.cuda.get_device_name(0)}; CPU: {cpu}"
    except ImportError:
        pass
    return f"CPU only (no CUDA GPU detected); CPU: {cpu}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--sample", type=Path, default=ROOT / "benchmark" / "sample.txt")
    parser.add_argument("--out", type=Path, default=ROOT / "profiling" / "s37-p1-report.md")
    args = parser.parse_args()
    if args.runs < 20:
        parser.error("at least 20 measured runs are required to report p95")

    from privacy_gateway.config import Settings
    from privacy_gateway.gateway import GatewayRequest, PrivacyGateway

    settings = Settings.from_env()
    expected_model = "llama3.2:latest"
    if settings.llm.model != expected_model or settings.qwen.model != expected_model:
        raise SystemExit(
            "Set GATEWAY_OLLAMA_MODEL and GATEWAY_QWEN_MODEL to llama3.2:latest; "
            "the profiling run refuses other models."
        )
    if not settings.qwen.enabled:
        raise SystemExit("Set GATEWAY_QWEN_ENABLED=true to profile the Qwen detector.")
    text = args.sample.read_text(encoding="utf-8")
    gateway = PrivacyGateway(settings)

    # A single warmup exercises the same full gateway path but is excluded.
    for index in range(args.warmup):
        gateway.run(GatewayRequest(text=text, conversation_id=f"profile-warmup-{index}"))
    samples: dict[str, list[float]] = defaultdict(list)
    totals: list[float] = []
    for index in range(args.runs):
        print(f"measured run {index + 1}/{args.runs}", flush=True)
        started = time.perf_counter()
        result = gateway.run(GatewayRequest(text=text, conversation_id=f"profile-{index}"))
        totals.append(time.perf_counter() - started)
        for name, seconds in result.timings.stages.items():
            samples[name].append(seconds)

    summary = aggregate(samples)
    bottleneck = max(summary, key=lambda name: summary[name]["p50_seconds"])
    profiler_command = (
        "profiling/.venv/Scripts/python.exe profiling/profile_pipeline.py "
        f"--runs {args.runs} --warmup {args.warmup}"
    )
    default_sample = ROOT / "benchmark" / "sample.txt"
    default_output = ROOT / "profiling" / "s37-p1-report.md"
    if args.sample != default_sample:
        profiler_command += f' --sample "{args.sample}"'
    if args.out != default_output:
        profiler_command += f' --out "{args.out}"'
    command = (
        "$env:GATEWAY_DETECTORS_ENABLED='regex,registry,domain'; "
        "$env:GATEWAY_OLLAMA_MODEL='llama3.2:latest'; "
        "$env:GATEWAY_OLLAMA_BASE_URL='http://127.0.0.1:11434'; "
        "$env:GATEWAY_QWEN_ENABLED='true'; "
        "$env:GATEWAY_QWEN_MODEL='llama3.2:latest'; "
        "$env:GATEWAY_QWEN_BASE_URL='http://127.0.0.1:11434'; "
        + profiler_command
    )
    lines = [
        "# S37-P1 stage profiling",
        "",
        f"Generated at (UTC): {datetime.now(UTC).isoformat()}",
        "",
        "Model: `llama3.2:latest` via local Ollama at `http://127.0.0.1:11434`.",
        f"Hardware: {hardware_note()}.",
        f"Measured runs: {args.runs}; warmup runs: {args.warmup}.",
        f"Input: `"
        f"{args.sample.relative_to(ROOT) if args.sample.is_relative_to(ROOT) else args.sample}` "
        f"({len(text)} characters).",
        "",
        "Exact command:",
        "```powershell",
        command,
        "```",
        "",
        "The gateway's built-in `Timings` records stage durations in seconds; "
        "this report aggregates those observed values.",
        "",
        "| Stage | Samples | p50 (s) | p95 (s) | Mean (s) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for name, row in summary.items():
        lines.append(
            f"| `{name}` | {row['n']} | {row['p50_seconds']:.6f} | "
            f"{row['p95_seconds']:.6f} | {row['mean_seconds']:.6f} |"
        )
    lines.extend(
        [
            "",
            f"Bottleneck by p50: `{bottleneck}` ({summary[bottleneck]['p50_seconds']:.6f} s).",
            f"End-to-end wall time p50: {percentile(totals, 0.50):.6f} s; "
            f"p95: {percentile(totals, 0.95):.6f} s.",
            "",
            "The Qwen detector and downstream LLM use local Ollama with the same model. "
            "Their stage values are included separately (`detect.qwen`, `llm.invoke`, and any retry).",
            "",
        ]
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"stages": summary, "bottleneck": bottleneck, "report": str(args.out)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
