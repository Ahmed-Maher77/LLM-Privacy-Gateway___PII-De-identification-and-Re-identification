"""Profile the checked-out 05 gateway and write a Markdown stage report."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
import json
import math
from pathlib import Path
import platform
import statistics
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VARIANT = ROOT / "05-python-presidio-bert-qwen-gateway"
_VARIANT_SRC = str(VARIANT / "src")
if _VARIANT_SRC not in sys.path:
    sys.path.insert(0, _VARIANT_SRC)

EXPECTED_MODEL = "llama3.2:latest"
DEFAULT_VARIANT_DETECTORS: tuple[str, ...] = ("regex", "registry", "domain", "presidio", "ner")
DEFAULT_QWEN_MODEL = "qwen2.5:7b-instruct"
_EXCLUDED_DETECTOR_NOTES: dict[str, str] = {
    "presidio": "spaCy `en_core_web_lg` model is not installed in this environment (out of scope)",
    "ner": "`dslim/bert-base-NER` model is not installed in this environment (out of scope)",
}


@dataclass(frozen=True, slots=True)
class LLMCallRecord:
    """Character-level volume recorded for one LLM call."""

    prompt_chars: int
    response_chars: int
    response_text: str


class InstrumentedLLMClient:
    """Transparent LLMClient wrapper that counts calls and payload sizes."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.name = getattr(inner, "name", "unknown")
        self.model = getattr(inner, "model", "")
        self._records: list[LLMCallRecord] = []

    def invoke(self, prompt: str, *, system: str | None = None) -> Any:
        response = self._inner.invoke(prompt, system=system)
        prompt_chars = len(prompt) + (len(system) if system else 0)
        text = getattr(response, "text", str(response))
        self._records.append(
            LLMCallRecord(
                prompt_chars=prompt_chars,
                response_chars=len(text),
                response_text=text,
            )
        )
        return response

    def health(self) -> bool:
        return bool(self._inner.health())

    def drain_records(self) -> list[LLMCallRecord]:
        records = list(self._records)
        self._records.clear()
        return records


@dataclass(frozen=True, slots=True)
class ResourceCounts:
    """Counts of variant 05 external config/resource entries loaded into memory."""

    domain_terms: int
    domain_term_groups: int
    domain_patterns: int
    allowlist_entries: int
    denylist_entries: int


@dataclass(slots=True)
class GatewayBundle:
    """Reusable gateway instance paired with loaded resource counts and call recorders."""

    gateway: Any
    resources: ResourceCounts
    qwen_client: InstrumentedLLMClient | None = None
    llm_client: InstrumentedLLMClient | None = None
    qwen_max_chars: int = 4000


@dataclass(frozen=True, slots=True)
class ProfileOutcome:
    """Aggregated stage timings, health checks, retry counts, and call volumes."""

    summary: dict[str, dict[str, float | int]]
    bottleneck: str
    totals: list[float]
    runs: int
    warmup: int
    resources: ResourceCounts
    status_counts: dict[str, int]
    degraded_detector_runs: int
    runs_with_warnings: int
    warning_counts: dict[str, int]
    llm_retry_runs: int
    total_llm_retries: int
    qwen_retry_runs: int
    total_qwen_retries: int
    qwen_parse_failures: int
    qwen_parse_exhausted_runs: int
    counter_summary: dict[str, dict[str, float | int]]
    qwen_calls_mean: float
    qwen_prompt_chars_mean: float
    qwen_response_chars_per_run_mean: float
    qwen_response_chars_per_call_mean: float
    llm_invoke_calls_mean: float
    llm_invoke_prompt_chars_mean: float
    llm_invoke_response_chars_mean: float


def percentile(values: list[float], quantile: float) -> float:
    """Nearest-rank percentile (1-based rank, rounded up)."""
    if not values:
        raise ValueError("percentile requires at least one value")
    if math.isnan(quantile) or not (0 < quantile <= 1):
        raise ValueError("quantile must be in (0, 1]")
    ordered = sorted(values)
    return ordered[math.ceil(quantile * len(ordered)) - 1]


def aggregate(
    samples: dict[str, list[float]], *, total_runs: int | None = None
) -> dict[str, dict[str, float | int]]:
    """Summarize observed stage durations in seconds.

    When ``total_runs`` is provided, conditional stages that occurred in fewer
    than ``total_runs`` runs are zero-padded for the runs in which they did not
    execute so percentiles and means reflect all measured runs.
    """
    if total_runs is not None and total_runs <= 0:
        raise ValueError("total_runs must be positive")
    summary: dict[str, dict[str, float | int]] = {}
    for name, values in sorted(samples.items()):
        if not values:
            continue
        occurrences = len(values)
        if total_runs is not None:
            if occurrences > total_runs:
                raise ValueError(
                    f"stage {name!r} has {occurrences} samples, exceeding total_runs={total_runs}"
                )
            full_values = [*values, *([0.0] * (total_runs - occurrences))]
        else:
            full_values = list(values)
        summary[name] = {
            "n": len(full_values),
            "occurrences": occurrences,
            "p50_seconds": percentile(full_values, 0.50),
            "p95_seconds": percentile(full_values, 0.95),
            "mean_seconds": statistics.fmean(full_values),
        }
    return summary


def select_bottleneck(summary: dict[str, dict[str, float | int]]) -> str:
    """Select the stage with the highest p50 duration (mean breaks ties)."""
    if not summary:
        raise ValueError("cannot select a bottleneck from an empty summary")
    return max(
        summary,
        key=lambda name: (
            float(summary[name]["p50_seconds"]),
            float(summary[name]["mean_seconds"]),
            name,
        ),
    )


def hardware_note() -> str:
    """Report CUDA availability when torch is installed, or state unknown if absent."""
    cpu = platform.processor() or platform.machine()
    try:
        import torch
    except ImportError:
        return f"GPU status unknown (torch not installed); CPU: {cpu}"
    if torch.cuda.is_available():
        return f"GPU detected: {torch.cuda.get_device_name(0)}; CPU: {cpu}"
    return f"CPU only (no CUDA GPU detected); CPU: {cpu}"


def validate_settings(settings: Any, *, expected_model: str = EXPECTED_MODEL) -> None:
    """Refuse non-Ollama providers, unapproved models, or disabled Qwen detector."""
    if settings.llm.provider != "ollama":
        raise SystemExit(
            f"Refusing to profile GATEWAY_LLM_PROVIDER={settings.llm.provider!r}; "
            "this script requires 'ollama'."
        )
    if settings.llm.model != expected_model or settings.qwen.model != expected_model:
        raise SystemExit(
            f"Set GATEWAY_OLLAMA_MODEL and GATEWAY_QWEN_MODEL to {expected_model}; "
            "the profiling run refuses other models."
        )
    if not settings.qwen.enabled:
        raise SystemExit("Set GATEWAY_QWEN_ENABLED=true to profile the Qwen detector.")


def resolve_variant_paths(settings: Any, variant_dir: Path = VARIANT) -> Any:
    """Resolve variant 05's default relative config/resource paths against variant_dir."""

    def _resolve(path: Path) -> Path:
        return path if path.is_absolute() else (variant_dir / path)

    return replace(
        settings,
        detectors=replace(
            settings.detectors,
            domain_lexicon_path=_resolve(settings.detectors.domain_lexicon_path),
        ),
        policy_path=_resolve(settings.policy_path),
        allowlist_path=_resolve(settings.allowlist_path),
        denylist_path=_resolve(settings.denylist_path),
    )


def build_gateway(settings: Any, *, variant_dir: Path = VARIANT) -> GatewayBundle:
    """Construct detectors and LLM clients once and verify resource loading."""
    from privacy_gateway.detectors.base import build_detector
    from privacy_gateway.gateway import PrivacyGateway
    from privacy_gateway.llm.base import build_llm
    from privacy_gateway.llm.ollama_client import OllamaClient

    resolved = resolve_variant_paths(settings, variant_dir)
    qwen_client: InstrumentedLLMClient | None = None
    detectors: list[Any] = []
    for name in resolved.detectors.enabled:
        if name == "qwen":
            raw_qwen = OllamaClient(
                model=resolved.qwen.model,
                base_url=resolved.qwen.base_url,
                temperature=resolved.qwen.temperature,
                timeout_seconds=resolved.qwen.timeout_seconds,
            )
            qwen_client = InstrumentedLLMClient(raw_qwen)
            detectors.append(
                build_detector(
                    name,
                    resolved.detectors,
                    settings=resolved.qwen,
                    client=qwen_client,
                )
            )
        else:
            detectors.append(build_detector(name, resolved.detectors))

    llm_client = InstrumentedLLMClient(build_llm(resolved.llm))
    gateway = PrivacyGateway(resolved, detectors=detectors, llm=llm_client)

    domain_det = next((d for d in detectors if getattr(d, "name", "") == "domain"), None)
    if domain_det is not None:
        domain_term_groups = len(domain_det.lexicon.terms)
        domain_terms = sum(len(entries) for entries in domain_det.lexicon.terms.values())
        domain_patterns = len(domain_det.lexicon.patterns)
    else:
        domain_term_groups = 0
        domain_terms = 0
        domain_patterns = 0

    allowlist_entries = len(gateway.policy.allowlist)
    denylist_entries = len(gateway.policy.denylist)

    if "domain" in resolved.detectors.enabled and (domain_terms == 0 or domain_patterns == 0):
        raise RuntimeError(
            "DomainDetector loaded 0 terms or 0 patterns "
            f"(lexicon={resolved.detectors.domain_lexicon_path}, "
            f"terms={domain_terms}, patterns={domain_patterns})."
        )
    if allowlist_entries == 0:
        raise RuntimeError(
            f"PolicyEngine loaded 0 allowlist entries (path={resolved.allowlist_path})."
        )

    resources = ResourceCounts(
        domain_terms=domain_terms,
        domain_term_groups=domain_term_groups,
        domain_patterns=domain_patterns,
        allowlist_entries=allowlist_entries,
        denylist_entries=denylist_entries,
    )
    return GatewayBundle(
        gateway=gateway,
        resources=resources,
        qwen_client=qwen_client,
        llm_client=llm_client,
        qwen_max_chars=resolved.qwen.max_chars,
    )


def _summarize_counters(
    counter_runs: list[dict[str, int]], runs: int
) -> dict[str, dict[str, float | int]]:
    keys = sorted({key for row in counter_runs for key in row})
    out: dict[str, dict[str, float | int]] = {}
    for key in keys:
        values = [int(row.get(key, 0)) for row in counter_runs]
        float_values = [float(v) for v in values]
        out[key] = {
            "mean": statistics.fmean(float_values),
            "p50": percentile(float_values, 0.50),
            "min": min(values),
            "max": max(values),
            "total": sum(values),
            "runs": runs,
        }
    return out


def run_profile(
    bundle: GatewayBundle,
    text: str,
    *,
    runs: int,
    warmup: int,
    progress: bool = True,
) -> ProfileOutcome:
    """Execute warmup and measured runs, checking degradation and recording counters."""
    from privacy_gateway.detectors.qwen_detector import (
        QwenParseError,
        parse_qwen_response,
        split_for_context,
    )
    from privacy_gateway.gateway import GatewayRequest

    for index in range(warmup):
        if bundle.qwen_client is not None:
            bundle.qwen_client.drain_records()
        if bundle.llm_client is not None:
            bundle.llm_client.drain_records()
        warm_result = bundle.gateway.run(
            GatewayRequest(text=text, conversation_id=f"profile-warmup-{index}")
        )
        if bundle.qwen_client is not None:
            bundle.qwen_client.drain_records()
        if bundle.llm_client is not None:
            bundle.llm_client.drain_records()
        degraded = tuple(getattr(warm_result.sanitize, "degraded_detectors", ()))
        if degraded:
            raise RuntimeError(f"warmup run {index + 1} had degraded detector(s): {degraded}")

    samples: dict[str, list[float]] = defaultdict(list)
    totals: list[float] = []
    status_counts: Counter[str] = Counter()
    warning_counts: Counter[str] = Counter()
    counter_runs: list[dict[str, int]] = []

    degraded_detector_runs = 0
    runs_with_warnings = 0
    llm_retry_runs = 0
    total_llm_retries = 0
    qwen_retry_runs = 0
    total_qwen_retries = 0
    qwen_parse_failures = 0
    qwen_parse_exhausted_runs = 0

    qwen_call_counts: list[int] = []
    qwen_prompt_lengths: list[int] = []
    qwen_response_lengths_per_call: list[int] = []
    qwen_response_lengths_per_run: list[int] = []
    llm_invoke_call_counts: list[int] = []
    llm_invoke_prompt_lengths: list[int] = []
    llm_invoke_response_lengths: list[int] = []

    for index in range(runs):
        if progress:
            print(f"measured run {index + 1}/{runs}", flush=True)
        if bundle.qwen_client is not None:
            bundle.qwen_client.drain_records()
        if bundle.llm_client is not None:
            bundle.llm_client.drain_records()

        started = time.perf_counter()
        result = bundle.gateway.run(GatewayRequest(text=text, conversation_id=f"profile-{index}"))
        totals.append(time.perf_counter() - started)

        qwen_records = bundle.qwen_client.drain_records() if bundle.qwen_client is not None else []
        llm_records = bundle.llm_client.drain_records() if bundle.llm_client is not None else []

        degraded = tuple(getattr(result.sanitize, "degraded_detectors", ()))
        if degraded:
            degraded_detector_runs += 1
            raise RuntimeError(
                f"measured run {index + 1}/{runs} had degraded detector(s): {', '.join(degraded)}"
            )

        status_counts[str(result.status)] += 1
        warnings = tuple(getattr(result, "warnings", ()))
        if warnings:
            runs_with_warnings += 1
            warning_counts.update(warnings)

        retries = int(getattr(result, "llm_retries", 0))
        if retries > 0:
            llm_retry_runs += 1
            total_llm_retries += retries

        for name, seconds in result.timings.stages.items():
            samples[name].append(float(seconds))
        counter_runs.append(dict(getattr(result.timings, "counters", {})))

        if qwen_records:
            normalized_obj = getattr(result.sanitize, "normalized", None)
            normalized_text = getattr(normalized_obj, "text", None) or text
            windows = max(1, len(split_for_context(normalized_text, bundle.qwen_max_chars)))
            run_qwen_retries = max(0, len(qwen_records) - windows)
            if run_qwen_retries > 0:
                qwen_retry_runs += 1
                total_qwen_retries += run_qwen_retries

            run_parse_failures = 0
            for rec in qwen_records:
                qwen_prompt_lengths.append(rec.prompt_chars)
                qwen_response_lengths_per_call.append(rec.response_chars)
                try:
                    parse_qwen_response(rec.response_text)
                except QwenParseError:
                    run_parse_failures += 1
            qwen_parse_failures += run_parse_failures
            if run_parse_failures > run_qwen_retries:
                qwen_parse_exhausted_runs += 1

            qwen_call_counts.append(len(qwen_records))
            qwen_response_lengths_per_run.append(sum(r.response_chars for r in qwen_records))

        if llm_records:
            llm_invoke_call_counts.append(1)
            llm_invoke_prompt_lengths.append(llm_records[0].prompt_chars)
            llm_invoke_response_lengths.append(llm_records[0].response_chars)

    summary = aggregate(samples, total_runs=runs)
    bottleneck = select_bottleneck(summary)
    counter_summary = _summarize_counters(counter_runs, runs)

    return ProfileOutcome(
        summary=summary,
        bottleneck=bottleneck,
        totals=totals,
        runs=runs,
        warmup=warmup,
        resources=bundle.resources,
        status_counts=dict(sorted(status_counts.items())),
        degraded_detector_runs=degraded_detector_runs,
        runs_with_warnings=runs_with_warnings,
        warning_counts=dict(sorted(warning_counts.items())),
        llm_retry_runs=llm_retry_runs,
        total_llm_retries=total_llm_retries,
        qwen_retry_runs=qwen_retry_runs,
        total_qwen_retries=total_qwen_retries,
        qwen_parse_failures=qwen_parse_failures,
        qwen_parse_exhausted_runs=qwen_parse_exhausted_runs,
        counter_summary=counter_summary,
        qwen_calls_mean=statistics.fmean(qwen_call_counts) if qwen_call_counts else 0.0,
        qwen_prompt_chars_mean=(
            statistics.fmean(qwen_prompt_lengths) if qwen_prompt_lengths else 0.0
        ),
        qwen_response_chars_per_run_mean=(
            statistics.fmean(qwen_response_lengths_per_run)
            if qwen_response_lengths_per_run
            else 0.0
        ),
        qwen_response_chars_per_call_mean=(
            statistics.fmean(qwen_response_lengths_per_call)
            if qwen_response_lengths_per_call
            else 0.0
        ),
        llm_invoke_calls_mean=(
            statistics.fmean(llm_invoke_call_counts) if llm_invoke_call_counts else 0.0
        ),
        llm_invoke_prompt_chars_mean=(
            statistics.fmean(llm_invoke_prompt_lengths) if llm_invoke_prompt_lengths else 0.0
        ),
        llm_invoke_response_chars_mean=(
            statistics.fmean(llm_invoke_response_lengths) if llm_invoke_response_lengths else 0.0
        ),
    )


def _display_path(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


def build_exact_command(
    settings: Any, *, runs: int, warmup: int, sample: Path, out: Path
) -> str:
    """Construct a reproducible PowerShell command directly from ``settings``."""
    base_detectors = [d for d in settings.detectors.enabled if d != "qwen"]
    if not base_detectors:
        base_detectors = list(settings.detectors.enabled)

    env_parts = [
        f"$env:GATEWAY_DETECTORS_ENABLED='{','.join(base_detectors)}'",
        f"$env:GATEWAY_LLM_PROVIDER='{settings.llm.provider}'",
        f"$env:GATEWAY_OLLAMA_MODEL='{settings.llm.model}'",
    ]
    if settings.llm.base_url:
        env_parts.append(f"$env:GATEWAY_OLLAMA_BASE_URL='{settings.llm.base_url}'")
    env_parts.extend(
        [
            f"$env:GATEWAY_QWEN_ENABLED='{str(settings.qwen.enabled).lower()}'",
            f"$env:GATEWAY_QWEN_MODEL='{settings.qwen.model}'",
        ]
    )
    if settings.qwen.base_url:
        env_parts.append(f"$env:GATEWAY_QWEN_BASE_URL='{settings.qwen.base_url}'")

    profiler_command = (
        "profiling/.venv/Scripts/python.exe profiling/profile_pipeline.py "
        f"--runs {runs} --warmup {warmup}"
    )
    if sample.resolve() != (ROOT / "benchmark" / "sample.txt").resolve():
        profiler_command += f' --sample "{sample}"'
    if out.resolve() != (ROOT / "profiling" / "s37-p1-report.md").resolve():
        profiler_command += f' --out "{out}"'
    return "; ".join([*env_parts, profiler_command])


def build_qwen_vs_llm_note(outcome: ProfileOutcome) -> str:
    """Explain the recorded detect.qwen vs llm.invoke timing from measured counters."""
    if "detect.qwen" not in outcome.summary or "llm.invoke" not in outcome.summary:
        return (
            "Recorded stage breakdown did not include both `detect.qwen` and `llm.invoke`."
        )

    qwen_p50 = float(outcome.summary["detect.qwen"]["p50_seconds"])
    llm_p50 = float(outcome.summary["llm.invoke"]["p50_seconds"])
    ratio_text = f" ({qwen_p50 / llm_p50:.2f}x)" if llm_p50 > 0 else ""
    entities_qwen_mean = float(outcome.counter_summary.get("entities.qwen", {}).get("mean", 0.0))

    reasons: list[str] = []
    if outcome.total_qwen_retries > 0:
        reasons.append(
            f"`QwenDetector` triggered {outcome.total_qwen_retries} internal JSON-parse "
            f"retries across {outcome.qwen_retry_runs}/{outcome.runs} runs "
            f"({outcome.qwen_calls_mean:.2f} calls/run vs {outcome.llm_invoke_calls_mean:.2f} "
            "call/run for `llm.invoke`)"
        )
    if outcome.qwen_response_chars_per_run_mean > outcome.llm_invoke_response_chars_mean:
        reasons.append(
            "`detect.qwen` generated more output characters per run "
            f"({outcome.qwen_response_chars_per_run_mean:.1f} chars/run, "
            f"{outcome.qwen_response_chars_per_call_mean:.1f} chars/call) than `llm.invoke` "
            f"({outcome.llm_invoke_response_chars_mean:.1f} chars/run)"
        )
    if outcome.qwen_prompt_chars_mean > outcome.llm_invoke_prompt_chars_mean:
        reasons.append(
            "`detect.qwen` received a larger prompt per call "
            f"({outcome.qwen_prompt_chars_mean:.1f} chars vs "
            f"{outcome.llm_invoke_prompt_chars_mean:.1f} chars for `llm.invoke`)"
        )
    if not reasons:
        reasons.append(
            "the measured prompt/response character volumes and call counts "
            f"(`detect.qwen`: {outcome.qwen_calls_mean:.2f} calls/run, "
            f"{outcome.qwen_prompt_chars_mean:.1f} prompt chars, "
            f"{outcome.qwen_response_chars_per_run_mean:.1f} response chars; "
            f"`llm.invoke`: {outcome.llm_invoke_calls_mean:.2f} calls/run, "
            f"{outcome.llm_invoke_prompt_chars_mean:.1f} prompt chars, "
            f"{outcome.llm_invoke_response_chars_mean:.1f} response chars)"
        )

    return (
        f"Why `detect.qwen` vs `llm.invoke` differed: `detect.qwen` p50 was {qwen_p50:.6f} s "
        f"compared with `llm.invoke` p50 {llm_p50:.6f} s{ratio_text}. "
        f"Recorded counters show {outcome.qwen_calls_mean:.2f} Ollama calls/run for `detect.qwen`, "
        f"{outcome.total_qwen_retries} internal parse retries ({outcome.qwen_parse_failures} parse "
        f"errors, {outcome.qwen_parse_exhausted_runs} parse-exhausted runs), and "
        f"{entities_qwen_mean:.2f} grounded `entities.qwen` per run; `llm.invoke` made "
        f"{outcome.llm_invoke_calls_mean:.2f} call/run (plus {outcome.total_llm_retries} drift "
        f"`llm.retry` calls). On these numbers, "
        + "; and ".join(reasons)
        + "."
    )


def render_report(
    settings: Any,
    outcome: ProfileOutcome,
    *,
    sample: Path,
    text_length: int,
    out: Path = ROOT / "profiling" / "s37-p1-report.md",
    hardware: str | None = None,
    generated_at: str | None = None,
) -> str:
    """Render the Markdown profiling report using values derived from settings and outcome."""
    llm_url = settings.llm.base_url or "Ollama default URL"
    qwen_url = settings.qwen.base_url or "Ollama default URL"
    enabled = list(settings.detectors.enabled)
    excluded = [name for name in DEFAULT_VARIANT_DETECTORS if name not in enabled]

    qwen_note = (
        f"Qwen-style detector `{settings.qwen.model}` (substituting for variant 05 default "
        f"`{DEFAULT_QWEN_MODEL}`)"
        if settings.qwen.model != DEFAULT_QWEN_MODEL
        else f"Qwen detector `{settings.qwen.model}`"
    )
    if excluded:
        excluded_parts = [
            f"`{name}` ({_EXCLUDED_DETECTOR_NOTES[name]})"
            if name in _EXCLUDED_DETECTOR_NOTES
            else f"`{name}`"
            for name in excluded
        ]
        excluded_line = f"Excluded default detectors: {', '.join(excluded_parts)}."
    else:
        excluded_line = "Excluded default detectors: none (all default variant 05 detectors enabled)."

    command = build_exact_command(
        settings,
        runs=outcome.runs,
        warmup=outcome.warmup,
        sample=sample,
        out=out,
    )
    status_text = ", ".join(f"`{k}`={v}" for k, v in outcome.status_counts.items()) or "none"

    lines = [
        "# S37-P1 stage profiling",
        "",
        f"Generated at (UTC): {generated_at or datetime.now(UTC).isoformat()}",
        "",
        (
            f"Provider: `{settings.llm.provider}`; downstream LLM `{settings.llm.model}` at "
            f"`{llm_url}`; {qwen_note} at `{qwen_url}`."
        ),
        f"Enabled detectors: {', '.join(f'`{name}`' for name in enabled)}.",
        excluded_line,
        (
            "Loaded variant 05 resources: "
            f"domain lexicon {outcome.resources.domain_terms} terms across "
            f"{outcome.resources.domain_term_groups} groups and "
            f"{outcome.resources.domain_patterns} regex patterns; "
            f"allowlist {outcome.resources.allowlist_entries} entries; "
            f"denylist {outcome.resources.denylist_entries} entries."
        ),
        (
            "Gateway reuse: detectors and Ollama clients were constructed once and reused "
            "across warmup and measured runs (fresh `Timings` and `MappingStore` per run)."
        ),
        f"Hardware: {hardware or hardware_note()}.",
        f"Measured runs: {outcome.runs}; warmup runs: {outcome.warmup}.",
        f"Input: `{_display_path(sample)}` ({text_length} characters).",
        "",
        "Exact command:",
        "```powershell",
        command,
        "```",
        "",
        (
            "The gateway's built-in `Timings` records stage durations in seconds. "
            "Percentiles and means below cover all measured runs (conditional stages that "
            "did not execute in a run are counted as `0.000000 s`)."
        ),
        "",
        "| Stage | Occurred | p50 (s) | p95 (s) | Mean (s) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for name, row in outcome.summary.items():
        lines.append(
            f"| `{name}` | {row['occurrences']}/{row['n']} | "
            f"{row['p50_seconds']:.6f} | {row['p95_seconds']:.6f} | "
            f"{row['mean_seconds']:.6f} |"
        )

    lines.extend(
        [
            "",
            (
                f"Bottleneck by p50: `{outcome.bottleneck}` "
                f"({outcome.summary[outcome.bottleneck]['p50_seconds']:.6f} s)."
            ),
            (
                f"End-to-end wall time p50: {percentile(outcome.totals, 0.50):.6f} s; "
                f"p95: {percentile(outcome.totals, 0.95):.6f} s."
            ),
            "",
            "## Run health, retries, and counters",
            "",
            f"- Result statuses: {status_text}.",
            f"- Degraded-detector runs: {outcome.degraded_detector_runs}/{outcome.runs}.",
            f"- Runs with warnings: {outcome.runs_with_warnings}/{outcome.runs}.",
            (
                f"- Downstream `llm.retry` drift turns: {outcome.total_llm_retries} across "
                f"{outcome.llm_retry_runs}/{outcome.runs} runs."
            ),
            (
                f"- `QwenDetector` internal JSON-parse retries: {outcome.total_qwen_retries} "
                f"across {outcome.qwen_retry_runs}/{outcome.runs} runs "
                f"({outcome.qwen_parse_failures} parse errors; "
                f"{outcome.qwen_parse_exhausted_runs} parse-exhausted runs)."
            ),
            "",
        ]
    )

    if outcome.warning_counts:
        lines.append("Observed warnings:")
        for msg, count in outcome.warning_counts.items():
            lines.append(f"- `{msg}` ({count}/{outcome.runs} runs)")
        lines.append("")

    if outcome.counter_summary:
        lines.extend(
            [
                "| Counter | Mean / run | p50 | Min | Max | Total |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for name, row in outcome.counter_summary.items():
            lines.append(
                f"| `{name}` | {row['mean']:.2f} | {row['p50']:.1f} | "
                f"{row['min']} | {row['max']} | {row['total']} |"
            )
        lines.append("")

    lines.append(build_qwen_vs_llm_note(outcome))
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate CLI arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--sample", type=Path, default=ROOT / "benchmark" / "sample.txt")
    parser.add_argument("--out", type=Path, default=ROOT / "profiling" / "s37-p1-report.md")
    args = parser.parse_args(argv)
    if args.runs < 20:
        parser.error("at least 20 measured runs are required to report p95")
    if args.warmup < 0:
        parser.error("--warmup must be >= 0")
    return args


def main(
    argv: Sequence[str] | None = None,
    *,
    settings: Any | None = None,
    gateway_bundle: GatewayBundle | None = None,
) -> int:
    """Entry point for S37-P1 stage profiling."""
    args = parse_args(argv)

    from privacy_gateway.config import Settings

    active_settings = settings if settings is not None else Settings.from_env()
    validate_settings(active_settings)
    text = args.sample.read_text(encoding="utf-8")
    bundle = gateway_bundle if gateway_bundle is not None else build_gateway(active_settings)
    outcome = run_profile(bundle, text, runs=args.runs, warmup=args.warmup)

    report = render_report(
        active_settings,
        outcome,
        sample=args.sample,
        text_length=len(text),
        out=args.out,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    print(
        json.dumps(
            {
                "stages": outcome.summary,
                "bottleneck": outcome.bottleneck,
                "degraded_detector_runs": outcome.degraded_detector_runs,
                "status_counts": outcome.status_counts,
                "counters": outcome.counter_summary,
                "report": str(args.out),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
