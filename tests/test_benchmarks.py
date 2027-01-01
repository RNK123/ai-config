#!/usr/bin/env python3
"""Unit tests for public benchmark parsing, alias matching, fallback, and scoring."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router" / "src"))

import benchmarks  # noqa: E402


def _arena_page(rows: list[dict], total: int | None = None) -> str:
    payload = {
        "rows": [{"row": row} for row in rows],
        "num_rows_total": total if total is not None else len(rows),
    }
    return json.dumps(payload)


class PublicNameAndAliasTests(unittest.TestCase):
    def test_extract_public_model_slug_strips_effort_quant_and_wrappers(self) -> None:
        self.assertEqual(
            benchmarks.extract_public_model_slug("DeepSeek-V4.1-Flash-20261214 (Max)"),
            "deepseek-v4-1-flash-20261214",
        )
        self.assertEqual(
            benchmarks.extract_public_model_slug("NVIDIA-Nemotron-3.5-Super-VL-120B-A12B (NVFP4)"),
            "nvidia-nemotron-3-5-super-vl-120b-a12b",
        )
        self.assertEqual(
            benchmarks.extract_public_model_slug("OpenHands + Qwen3-Coder (high)"),
            "qwen3-coder",
        )
        self.assertEqual(benchmarks.extract_public_model_slug("Hy4 Flash"), "hy4-flash")
        self.assertEqual(benchmarks.extract_public_model_slug("gpt-oss-120b"), "gpt-oss-120b")

    def test_index_keys_expand_dates_beam_and_nemotron_families(self) -> None:
        keys = benchmarks._index_keys_for_slug("deepseek-v4-1-flash-20261214")
        self.assertIn("deepseek-v4-1-flash-1214", keys)
        self.assertIn("deepseek-v4-1-flash", keys)
        beam = benchmarks._index_keys_for_slug("beam-1-0-501b-a23b")
        self.assertIn("beam-contributor", beam)
        nemo = benchmarks._index_keys_for_slug("nvidia-nemotron-3-5-super-vl-120b-a12b")
        self.assertIn("nemotron-3-5-super-vl", nemo)

    def test_candidate_slugs_cover_configured_free_and_go_labels(self) -> None:
        cases = {
            "apinex/free/deepseek-v4.1-flash-1214": "deepseek-v4-1-flash-1214",
            "opencode-go/beam-contributor": "beam-contributor",
            "openrouter/nvidia/nemotron-3.5-super-vl:free": "nemotron-3-5-super-vl",
            "groq/openai/gpt-oss-120b": "gpt-oss-120b",
            "cheapllm/qwen4-35b-a3b": "qwen4-35b-a3b",
            "opencode-go/hy4-flash": "hy4-flash",
            "opencode-go/glm-5.3": "glm-5-3",
            "infron/deepseek/deepseek-v4.1-flash:free": "deepseek-v4-1-flash",
            "tokenlab/DeepSeek-V4.1-Flash": "deepseek-v4-1-flash",
            "infron/z-ai/glm-5.3-flash-abliterated:free": "glm-5-3-flash",
        }
        for label, expected in cases.items():
            slugs = benchmarks._candidate_slugs_for_label(label)
            self.assertIn(expected, slugs, msg=f"{label} -> {slugs}")
        beam = benchmarks._candidate_slugs_for_label("opencode-go/beam-contributor")
        self.assertIn("beam-1-0-501b-a23b", beam)
        dated = benchmarks._candidate_slugs_for_label("apinex/free/deepseek-v4.1-flash-1214")
        self.assertIn("deepseek-v4-1-flash-20261214", dated)


class ParserTests(unittest.TestCase):
    def test_fetch_arena_board_keeps_overall_max_rating(self) -> None:
        page = _arena_page(
            [
                {
                    "model_name": "DeepSeek-V4.1-Flash-20261214 (Max)",
                    "rating": 1401.5,
                    "category": "overall",
                },
                {
                    "model_name": "DeepSeek-V4.1-Flash-20261214 (High)",
                    "rating": 1390.0,
                    "category": "overall",
                },
                {
                    "model_name": "Should Ignore",
                    "rating": 1600.0,
                    "category": "coding",
                },
            ]
        )
        with mock.patch.object(benchmarks, "_http_get", return_value=page):
            scores, err = benchmarks._fetch_arena_board("webdev", "rating")
        self.assertIsNone(err)
        self.assertEqual(scores["deepseek-v4-1-flash-1214"], 1401.5)
        self.assertNotIn("should-ignore", scores)

    def test_fetch_terminalbench_skips_routers_and_keeps_best_accuracy(self) -> None:
        payload = {
            "rows": [
                {
                    "metadata": {
                        "is_router": True,
                        "model_display": {"label": "Copilot Fusion"},
                    },
                    "metrics": {"accuracy": 71.2},
                },
                {
                    "metadata": {
                        "model_display": {"label": "DeepSeek V4.1 Flash 1214"},
                        "reasoning_effort": "max",
                    },
                    "metrics": {"accuracy": 56.97},
                },
                {
                    "metadata": {
                        "model_display": {"label": "DeepSeek V4.1 Flash 1214"},
                        "reasoning_effort": "high",
                    },
                    "metrics": {"accuracy": 41.0},
                },
                {
                    "metadata": {"model_display": {"label": "Hy4 Flash"}},
                    "metrics": {"accuracy": 11.82},
                },
            ],
            "pagination": {"total_pages": 1},
        }
        with mock.patch.object(benchmarks, "_http_post_json", return_value=json.dumps(payload)):
            scores, err = benchmarks._fetch_terminalbench()
        self.assertIsNone(err)
        self.assertNotIn("copilot-fusion", scores)
        self.assertEqual(scores["deepseek-v4-1-flash-1214"], 56.97)
        self.assertEqual(scores["hy4-flash"], 11.82)

    def test_fetch_bughunt_skips_superseded_and_indexes_model_id(self) -> None:
        payload = {
            "runs": [
                {
                    "model": "DeepSeek V4.1 Flash 1214",
                    "model_id": "deepseek-flash",
                    "fixed": 49.0,
                    "superseded": False,
                },
                {
                    "model": "DeepSeek V4.1 Flash 1214",
                    "model_id": "deepseek-flash",
                    "fixed": 12.0,
                    "superseded": True,
                },
                {
                    "model": "Qwen4-35B-A3B 4-bit",
                    "model_id": "qwen/qwen4-35b-a3b",
                    "fixed": 15.0,
                    "superseded": False,
                },
                {
                    "model": "Qwen4-35B-A3B",
                    "model_id": "qwen4-35b-a3b",
                    "fixed": 19.0,
                    "superseded": False,
                },
                {
                    "model": "gpt-oss-120b",
                    "model_id": "openai/gpt-oss-120b",
                    "fixed": 0.0,
                    "superseded": False,
                },
            ]
        }
        with mock.patch.object(benchmarks, "_http_get", return_value=json.dumps(payload)):
            scores, err = benchmarks._fetch_bughunt()
        self.assertIsNone(err)
        self.assertEqual(scores["deepseek-v4-1-flash-1214"], 49.0)
        self.assertEqual(scores["qwen4-35b-a3b"], 19.0)
        self.assertEqual(scores["gpt-oss-120b"], 0.0)

    def test_fetch_aa_extracts_pro_terminalbench_when_present(self) -> None:
        payload = {
            "intelligence_index_version": 5,
            "tier": "pro",
            "pagination": {"has_more": False},
            "data": [
                {
                    "slug": "deepseek-v4-1-flash",
                    "name": "DeepSeek V4.1 Flash",
                    "evaluations": {
                        "artificial_analysis_intelligence_index": 40,
                        "artificial_analysis_engineering_index": 38,
                        "artificial_analysis_coding_index": 42,
                        "artificial_analysis_agentic_index": 36,
                        "terminalbench_v4_1": 0.57,
                    },
                    "performance_v3": {"mean_output_tokens_per_second": 80},
                }
            ],
        }
        with mock.patch.object(benchmarks, "_http_get", return_value=json.dumps(payload)):
            models, meta, err = benchmarks._fetch_artificial_analysis("test-key")
        self.assertIsNone(err)
        self.assertEqual(models["deepseek-v4-1-flash"]["tb"], 57.0)
        self.assertEqual(meta["ceilings"]["tb"], 57.0)

    def test_source_parsers_return_error_instead_of_raising(self) -> None:
        with mock.patch.object(benchmarks, "_http_get", side_effect=TimeoutError("slow")):
            scores, err = benchmarks._fetch_arena_board("agent", "score")
        self.assertEqual(scores, {})
        self.assertIn("TimeoutError", err or "")
        with mock.patch.object(benchmarks, "_http_post_json", side_effect=TimeoutError("slow")):
            scores, err = benchmarks._fetch_terminalbench()
        self.assertEqual(scores, {})
        self.assertIn("TimeoutError", err or "")


class ScoringAndFallbackTests(unittest.TestCase):
    def _cache(self) -> dict:
        return {
            "aa_meta": {"ceilings": {"intel": 50, "eng": 50, "code": 50, "agent": 50, "tb": 60}},
            "aa_models": {
                "deepseek-v4-1-flash": {
                    "intel": 40,
                    "eng": 38,
                    "code": 42,
                    "agent": 36,
                    "tb": None,
                },
                "glm-5-3": {"intel": 45, "eng": 44, "code": 46, "agent": 40, "tb": None},
            },
            "swebench": {"deepseek-v4-1-flash": 55.0, "glm-5-3": 48.0},
            "aider": {"deepseek-v4-1-flash": 70.0},
            "arena_text": {
                "deepseek-v4-1-flash": 1440.0,
                "glm-5-3": 1482.0,
                "gpt-oss-120b": 1351.0,
            },
            "arena_webdev": {
                "deepseek-v4-1-flash-1214": 1600.0,
                "beam-1-0-501b-a23b": 1500.0,
            },
            "arena_agent": {
                "deepseek-v4-1-flash-1214": 0.054,
                "hy4-flash": -0.042,
                "beam-1-0-501b-a23b": -0.135,
            },
            "terminalbench": {
                "deepseek-v4-1-flash-1214": 56.97,
                "hy4-flash": 11.82,
                "glm-5-3": 41.21,
            },
            "bughunt": {
                "deepseek-v4-1-flash-1214": 49.0,
                "qwen4-35b-a3b": 19.0,
                "gpt-oss-120b": 0.0,
            },
        }

    def test_lookup_normalizes_and_matches_aliases_across_new_sources(self) -> None:
        labels = [
            "apinex/free/deepseek-v4.1-flash-1214",
            "opencode-go/beam-contributor",
            "opencode-go/hy4-flash",
            "cheapllm/qwen4-35b-a3b",
            "groq/openai/gpt-oss-120b",
            "brand-new/unindexed-model",
        ]
        pub = benchmarks.lookup_public_scores(labels, cache=self._cache())
        ds = pub["apinex/free/deepseek-v4.1-flash-1214"]
        self.assertTrue(ds["matched"])
        self.assertTrue(any(s.startswith("Arena:") or s.startswith("CodeArena:") for s in ds["sources"]))
        self.assertTrue(any(s.startswith("TB:") for s in ds["sources"]))
        self.assertTrue(any(s.startswith("BugHunt:") for s in ds["sources"]))
        for key in ("pub_general", "pub_coding", "pub_agent"):
            self.assertGreaterEqual(ds[key], 0.0)
            self.assertLessEqual(ds[key], 1.0)
        self.assertEqual(ds["tb_pct"], 56.97)
        self.assertEqual(ds["bughunt_fixed"], 49.0)

        beam = pub["opencode-go/beam-contributor"]
        self.assertTrue(beam["matched"])
        self.assertEqual(beam["arena_webdev"], 1500.0)
        self.assertEqual(beam["arena_agent"], -0.135)

        hy4 = pub["opencode-go/hy4-flash"]
        self.assertEqual(hy4["tb_pct"], 11.82)
        self.assertGreaterEqual(hy4["pub_agent"], 0.0)
        self.assertLessEqual(hy4["pub_agent"], 1.0)

        oss = pub["groq/openai/gpt-oss-120b"]
        self.assertTrue(oss["matched"])
        self.assertEqual(oss["bughunt_fixed"], 0.0)

        unknown = pub["brand-new/unindexed-model"]
        self.assertFalse(unknown["matched"])
        self.assertLessEqual(unknown["pub_coding"], 0.50)

        # Stronger real-world evidence should outrank a weaker indexed model.
        self.assertGreater(ds["pub_coding"], pub["cheapllm/qwen4-35b-a3b"]["pub_coding"])

    def test_lookup_uses_aa_terminalbench_only_when_official_board_misses(self) -> None:
        cache = self._cache()
        cache["terminalbench"] = {}
        cache["aa_models"]["deepseek-v4-1-flash"]["tb"] = 57.0
        pub = benchmarks.lookup_public_scores(
            ["tokenlab/DeepSeek-V4.1-Flash"],
            cache=cache,
        )
        row = pub["tokenlab/DeepSeek-V4.1-Flash"]
        self.assertEqual(row["tb_pct"], 57.0)
        self.assertTrue(any(s.startswith("AA-TB:") for s in row["sources"]))

    def test_refresh_keeps_other_sources_when_one_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "public-benchmarks.json"
            path.write_text(
                json.dumps(
                    {
                        "fetched_epoch": 1.0,
                        "swebench": {"old-swe": 40.0},
                        "arena_text": {"old-arena": 1200.0},
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(benchmarks, "_load_aa_api_key", return_value="k"),
                mock.patch.object(
                    benchmarks,
                    "_fetch_artificial_analysis",
                    return_value=({"glm-5-3": {"intel": 40}}, {"version": 5, "scored_count": 1}, None),
                ),
                mock.patch.object(benchmarks, "_fetch_swebench", return_value=({}, "TimeoutError: swe")),
                mock.patch.object(benchmarks, "_fetch_aider", return_value=({"aider-m": 66.0}, None)),
                mock.patch.object(
                    benchmarks,
                    "_fetch_arena_board",
                    side_effect=lambda config, _field, category="overall": {
                        ("text_style_control", "overall"): ({"arena-m": 1400.0}, None),
                        ("text_style_control", "coding"): ({"arena-code-m": 1300.0}, None),
                        ("text_style_control", "hard_prompts"): ({"arena-hard-m": 1350.0}, None),
                        ("webdev", "overall"): ({}, "TimeoutError: webdev"),
                        ("agent", "overall"): ({"agent-m": 0.1}, None),
                        ("vision_style_control", "overall"): ({"arena-vision-m": 1200.0}, None),
                    }[(config, category)],
                ),
                mock.patch.object(benchmarks, "_fetch_terminalbench", return_value=({"tb-m": 33.0}, None)),
                mock.patch.object(benchmarks, "_fetch_bughunt", return_value=({}, "URLError: down")),
                mock.patch.object(benchmarks, "_fetch_aicodingdaily", return_value=({"acd-m": {"total": 80.0, "coding": 70.0, "agent": 60.0, "edge": 75.0, "penalty": 1.0, "complete": 6, "harness": "OpenCode"}}, None)),
            ):
                merged = benchmarks.refresh_public_benchmarks(force=True, path=path)

        self.assertEqual(merged["aa_models"]["glm-5-3"]["intel"], 40)
        self.assertEqual(merged["swebench"]["old-swe"], 40.0)
        self.assertEqual(merged["aider"]["aider-m"], 66.0)
        self.assertEqual(merged["arena_text"]["arena-m"], 1400.0)
        self.assertEqual(merged["arena_coding"]["arena-code-m"], 1300.0)
        self.assertEqual(merged["arena_hard"]["arena-hard-m"], 1350.0)
        self.assertEqual(merged["arena_agent"]["agent-m"], 0.1)
        self.assertEqual(merged["arena_vision"]["arena-vision-m"], 1200.0)
        self.assertIn("acd-m", merged["aicodingdaily"])
        self.assertEqual(merged["terminalbench"]["tb-m"], 33.0)
        self.assertEqual(merged["errors"]["swebench"], "TimeoutError: swe")
        self.assertEqual(merged["errors"]["arena_webdev"], "TimeoutError: webdev")
        self.assertEqual(merged["errors"]["bughunt"], "URLError: down")
        self.assertNotIn("artificial_analysis", merged["errors"])

        pub = benchmarks.lookup_public_scores(
            ["openrouter/z-ai/glm-5.3:free", "arena-m", "tb-m", "arena-code-m", "arena-hard-m", "arena-vision-m", "acd-m"],
            cache=merged,
        )
        self.assertTrue(pub["openrouter/z-ai/glm-5.3:free"]["matched"])
        for row in pub.values():
            self.assertGreaterEqual(row["pub_general"], 0.0)
            self.assertLessEqual(row["pub_general"], 1.0)
            self.assertGreaterEqual(row["pub_coding"], 0.0)
            self.assertLessEqual(row["pub_coding"], 1.0)
            self.assertGreaterEqual(row["pub_reasoning"], 0.0)
            self.assertLessEqual(row["pub_reasoning"], 1.0)
            self.assertGreaterEqual(row["pub_vision"], 0.0)
            self.assertLessEqual(row["pub_vision"], 1.0)


if __name__ == "__main__":
    unittest.main()
