import math
import os
from pathlib import Path
import random
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from privacy_gateway.config import DetectorSettings, LLMSettings, QwenSettings, Settings
from privacy_gateway.llm.base import LLMResponse
from privacy_gateway.observability.timing import Timings
from profile_pipeline import (
    EXPECTED_MODEL,
    GatewayBundle,
    InstrumentedLLMClient,
    ResourceCounts,
    aggregate,
    build_gateway,
    hardware_note,
    main,
    parse_args,
    percentile,
    run_profile,
    select_bottleneck,
    validate_settings,
)


class _FakeLLM:
    def __init__(self, responses: list[str]) -> None:
        self.name = "ollama"
        self.model = EXPECTED_MODEL
        self._responses = list(responses)
        self._index = 0

    def invoke(self, prompt: str, *, system: str | None = None) -> LLMResponse:
        text = self._responses[min(self._index, len(self._responses) - 1)]
        self._index += 1
        return LLMResponse(text=text, model=self.model)

    def health(self) -> bool:
        return True


class _StubGateway:
    def __init__(
        self,
        *,
        qwen_client: InstrumentedLLMClient | None = None,
        llm_client: InstrumentedLLMClient | None = None,
        degrade_on_call: int | None = None,
    ) -> None:
        self.calls = 0
        self.qwen_client = qwen_client
        self.llm_client = llm_client
        self.degrade_on_call = degrade_on_call

    def run(self, request):
        self.calls += 1
        is_warmup = request.conversation_id.startswith("profile-warmup-")
        timings = Timings()

        if is_warmup:
            timings.record("detect.qwen", 999.0)
            timings.record("llm.invoke", 888.0)
            timings.count("entities.qwen", 99)
        else:
            timings.record("detect.regex", 0.01)
            timings.record("detect.qwen", 10.0 + (self.calls % 3))
            timings.record("llm.invoke", 4.0)
            timings.count("entities.regex", 3)
            timings.count("entities.qwen", 2)
            if request.conversation_id == "profile-0":
                timings.record("llm.retry", 130.0)

        if self.qwen_client is not None:
            self.qwen_client.invoke("detect prompt " + request.text[:30])
            if not is_warmup and request.conversation_id == "profile-1":
                self.qwen_client.invoke("retry prompt " + request.text[:30])
        if self.llm_client is not None:
            self.llm_client.invoke("downstream prompt", system="system rules")
            if not is_warmup and request.conversation_id == "profile-0":
                self.llm_client.invoke("correction prompt", system="system rules")

        degraded = ("qwen",) if self.calls == self.degrade_on_call else ()
        warnings = ("placeholder drift",) if request.conversation_id == "profile-0" else ()
        llm_retries = 1 if request.conversation_id == "profile-0" else 0
        return SimpleNamespace(
            status="ok",
            sanitize=SimpleNamespace(
                degraded_detectors=degraded,
                normalized=SimpleNamespace(text=request.text),
            ),
            warnings=warnings,
            llm_retries=llm_retries,
            timings=timings,
        )


def _valid_settings(
    *,
    enabled: tuple[str, ...] = ("regex", "registry", "domain", "qwen"),
    provider: str = "ollama",
    llm_model: str = EXPECTED_MODEL,
    qwen_model: str = EXPECTED_MODEL,
    qwen_enabled: bool = True,
    llm_base_url: str | None = "http://127.0.0.1:11434",
    qwen_base_url: str | None = "http://127.0.0.1:11434",
) -> Settings:
    return Settings(
        detectors=DetectorSettings(enabled=enabled),
        qwen=QwenSettings(enabled=qwen_enabled, model=qwen_model, base_url=qwen_base_url),
        llm=LLMSettings(provider=provider, model=llm_model, base_url=llm_base_url),
    )


class ProfilePipelineTests(unittest.TestCase):
    def test_nearest_rank_percentiles_small_and_n20_n30(self):
        self.assertEqual(percentile([4.0, 1.0, 3.0, 2.0], 0.50), 2.0)
        self.assertEqual(percentile([4.0, 1.0, 3.0, 2.0], 0.95), 4.0)

        rng = random.Random(42)
        twenty = [float(i) for i in range(1, 21)]
        rng.shuffle(twenty)
        self.assertEqual(percentile(twenty, 0.50), 10.0)
        self.assertEqual(percentile(twenty, 0.95), 19.0)

        thirty = [float(i) for i in range(1, 31)]
        rng.shuffle(thirty)
        self.assertEqual(percentile(thirty, 0.50), 15.0)
        self.assertEqual(percentile(thirty, 0.95), 29.0)

    def test_percentile_rejects_empty_and_invalid_quantiles(self):
        with self.assertRaises(ValueError):
            percentile([], 0.5)
        for bad_q in (0.0, -0.1, 1.01, math.nan, math.inf, -math.inf):
            with self.subTest(quantile=bad_q), self.assertRaises(ValueError):
                percentile([1.0, 2.0], bad_q)

    def test_aggregate_and_bottleneck_with_conditional_stage(self):
        samples = {
            "detect.qwen": [10.0] * 30,
            "llm.invoke": [5.0] * 30,
            "llm.retry": [130.0],
        }
        summary = aggregate(samples, total_runs=30)
        self.assertEqual(summary["detect.qwen"]["occurrences"], 30)
        self.assertEqual(summary["detect.qwen"]["n"], 30)
        self.assertEqual(summary["llm.retry"]["occurrences"], 1)
        self.assertEqual(summary["llm.retry"]["n"], 30)
        self.assertEqual(summary["llm.retry"]["p50_seconds"], 0.0)
        self.assertEqual(summary["llm.retry"]["p95_seconds"], 0.0)
        self.assertAlmostEqual(summary["llm.retry"]["mean_seconds"], 130.0 / 30.0)
        self.assertEqual(select_bottleneck(summary), "detect.qwen")

    def test_cli_rejects_low_runs_and_negative_warmup(self):
        with self.assertRaises(SystemExit):
            parse_args(["--runs", "5"])
        with self.assertRaises(SystemExit):
            parse_args(["--runs", "20", "--warmup", "-1"])
        parsed = parse_args(["--runs", "20", "--warmup", "0"])
        self.assertEqual(parsed.runs, 20)
        self.assertEqual(parsed.warmup, 0)

    def test_validate_settings_provider_and_model_guards(self):
        validate_settings(_valid_settings())
        invalid_cases = [
            _valid_settings(provider="mock"),
            _valid_settings(provider="echo"),
            _valid_settings(llm_model="gpt-oss:120b-cloud"),
            _valid_settings(qwen_model="qwen2.5:7b-instruct"),
            _valid_settings(qwen_enabled=False),
        ]
        for bad_settings in invalid_cases:
            with self.subTest(settings=bad_settings), self.assertRaises(SystemExit):
                validate_settings(bad_settings)

    def test_resolve_variant_paths_and_reusable_gateway_loads_resources(self):
        settings = Settings.from_env(
            {
                "GATEWAY_DETECTORS_ENABLED": "regex,registry,domain",
                "GATEWAY_LLM_PROVIDER": "ollama",
                "GATEWAY_OLLAMA_MODEL": EXPECTED_MODEL,
                "GATEWAY_QWEN_ENABLED": "true",
                "GATEWAY_QWEN_MODEL": EXPECTED_MODEL,
            },
            dotenv=False,
        )
        previous_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                bundle = build_gateway(settings)
            finally:
                os.chdir(previous_cwd)

        self.assertGreater(bundle.resources.domain_terms, 0)
        self.assertGreater(bundle.resources.domain_patterns, 0)
        self.assertGreater(bundle.resources.allowlist_entries, 0)
        self.assertIsNotNone(bundle.gateway._explicit_detectors)
        self.assertIsNotNone(bundle.gateway._llm)

    def test_warmup_excluded_and_degraded_detector_fails_with_stub_gateway(self):
        qwen_client = InstrumentedLLMClient(
            _FakeLLM(
                [
                    "[]",  # warmup
                    "[]",  # profile-0
                    "not json",  # profile-1 attempt 1 -> parse error
                    '[{"text": "Alice", "entity_type": "PERSON"}]',  # profile-1 retry
                    "[]",  # subsequent runs
                ]
            )
        )
        llm_client = InstrumentedLLMClient(_FakeLLM(["Summary text."]))
        gateway = _StubGateway(qwen_client=qwen_client, llm_client=llm_client)
        bundle = GatewayBundle(
            gateway=gateway,
            resources=ResourceCounts(6, 2, 2, 110, 0),
            qwen_client=qwen_client,
            llm_client=llm_client,
        )
        outcome = run_profile(bundle, "Alice called support.", runs=20, warmup=1, progress=False)
        self.assertEqual(gateway.calls, 21)
        self.assertEqual(outcome.summary["detect.qwen"]["n"], 20)
        self.assertLess(outcome.summary["detect.qwen"]["p95_seconds"], 100.0)
        self.assertLess(max(outcome.totals), 100.0)
        self.assertEqual(outcome.summary["llm.retry"]["occurrences"], 1)
        self.assertEqual(outcome.summary["llm.retry"]["p50_seconds"], 0.0)
        self.assertEqual(outcome.bottleneck, "detect.qwen")
        self.assertEqual(outcome.total_llm_retries, 1)
        self.assertEqual(outcome.total_qwen_retries, 1)
        self.assertEqual(outcome.qwen_parse_failures, 1)
        self.assertEqual(outcome.qwen_parse_exhausted_runs, 0)

        for bad_call in (1, 2):
            degraded_gw = _StubGateway(degrade_on_call=bad_call)
            degraded_bundle = GatewayBundle(
                gateway=degraded_gw,
                resources=ResourceCounts(6, 2, 2, 110, 0),
            )
            with self.subTest(degrade_on_call=bad_call), self.assertRaises(RuntimeError):
                run_profile(degraded_bundle, "Alice", runs=20, warmup=1, progress=False)

    def test_report_generation_derives_settings_from_object(self):
        settings = _valid_settings(
            enabled=("regex", "domain", "qwen"),
            llm_base_url="http://127.0.0.1:22434",
            qwen_base_url="http://127.0.0.1:22434",
        )
        qwen_client = InstrumentedLLMClient(
            _FakeLLM(["[]", "not json", "[]"])
        )
        llm_client = InstrumentedLLMClient(_FakeLLM(["Short answer."]))
        gateway = _StubGateway(qwen_client=qwen_client, llm_client=llm_client)
        bundle = GatewayBundle(
            gateway=gateway,
            resources=ResourceCounts(6, 2, 2, 110, 0),
            qwen_client=qwen_client,
            llm_client=llm_client,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sample_path = tmp / "sample.txt"
            sample_path.write_text("Synthetic transcript with Alice.", encoding="utf-8")
            out_path = tmp / "report.md"

            rc = main(
                ["--runs", "20", "--warmup", "1", "--sample", str(sample_path), "--out", str(out_path)],
                settings=settings,
                gateway_bundle=bundle,
            )
            self.assertEqual(rc, 0)
            report = out_path.read_text(encoding="utf-8")

        self.assertIn("http://127.0.0.1:22434", report)
        self.assertIn("$env:GATEWAY_DETECTORS_ENABLED='regex,domain'", report)
        self.assertIn("$env:GATEWAY_LLM_PROVIDER='ollama'", report)
        self.assertIn("`presidio`", report)
        self.assertIn("`ner`", report)
        self.assertIn("qwen2.5:7b-instruct", report)
        self.assertIn("domain lexicon 6 terms across 2 groups and 2 regex patterns", report)
        self.assertIn("allowlist 110 entries", report)
        self.assertIn("| `detect.qwen` | 20/20 |", report)
        self.assertIn("| `llm.retry` | 1/20 |", report)
        self.assertIn("## Run health, retries, and counters", report)
        self.assertIn("Why `detect.qwen` vs `llm.invoke` differed:", report)

    def test_hardware_note_torch_missing(self):
        with patch.dict(sys.modules, {"torch": None}):
            note = hardware_note()
        self.assertIn("GPU status unknown", note)
        self.assertNotIn("no CUDA GPU detected", note)


if __name__ == "__main__":
    unittest.main()
