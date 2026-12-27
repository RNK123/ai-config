#!/usr/bin/env python3
"""Unit tests for public benchmark parsing, ACD/Arena axes, symbiosis, and optimization integration."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router" / "src"))

import benchmarks  # noqa: E402
import optimize  # noqa: E402
import symbiosis  # noqa: E402


class AICodingDailyAndArenaAxesTests(unittest.TestCase):
    def test_fetch_arena_board_filters_requested_category(self) -> None:
        payload = {
            "num_rows_total": 2,
            "rows": [
                {
                    "row": {
                        "model_name": "Alpha Model",
                        "rating": 1410.0,
                        "category": "coding",
                    }
                },
                {
                    "row": {
                        "model_name": "Beta Model",
                        "rating": 1500.0,
                        "category": "overall",
                    }
                },
            ],
        }
        captured_urls = []

        def mock_http_get(url: str, timeout: int = 15) -> str:
            captured_urls.append(url)
            return json.dumps(payload)

        with mock.patch.object(benchmarks, "_http_get", side_effect=mock_http_get):
            scores, err = benchmarks._fetch_arena_board("text_style_control", "rating", "coding")

        self.assertIsNone(err)
        self.assertTrue(any("coding" in url for url in captured_urls))
        self.assertIn("alpha-model", scores)
        self.assertEqual(scores["alpha-model"], 1410.0)
        self.assertNotIn("beta-model", scores)

    def test_score_aicodingdaily_row_guards_missing_project_and_penalizes_variance(self) -> None:
        row_a = {
            "total_score": 71.6,
            "consistency_penalty": 0.0,
            "edge_case_score": 20.0,
            "harness": "Codex CLI",
            "effort_level": "High",
            "project_scores": {
                "12-Laravel Code Quality": 9.6,
                "13-React-TS Code Quality": 9.7,
                "19-Python Code Quality": 17.8,
                "23-Improve-Speed": 14.5,
                "27-Bug Fixing Test": 0.0,
            },
        }
        entry_a = benchmarks._score_aicodingdaily_row(row_a)
        self.assertIsNotNone(entry_a)
        self.assertIsNone(entry_a["bugfix"])
        self.assertEqual(entry_a["complete"], 5)
        self.assertGreaterEqual(entry_a["total"], 85.0)

        row_b = {
            "total_score": 44.2,
            "consistency_penalty": 3.93,
            "edge_case_score": 2.6,
            "harness": "OpenCode",
            "project_scores": {
                "12-Laravel Code Quality": 7.5,
                "13-React-TS Code Quality": 7.6,
                "19-Python Code Quality": 11.9,
                "23-Improve-Speed": 3.4,
                "27-Bug Fixing Test": 15.2,
            },
        }
        entry_b = benchmarks._score_aicodingdaily_row(row_b)
        self.assertIsNotNone(entry_b)
        self.assertIsNotNone(entry_b["edge"])
        self.assertLess(entry_b["edge"], 15.0)

        row_base = {
            "total_score": 80.0,
            "consistency_penalty": 0.0,
            "edge_case_score": 15.0,
            "harness": "OpenCode",
            "project_scores": {
                "12-Laravel Code Quality": 9.0,
                "13-React-TS Code Quality": 9.0,
                "19-Python Code Quality": 15.0,
                "23-Improve-Speed": 10.0,
                "27-Bug Fixing Test": 10.0,
            },
        }
        row_penalized = dict(row_base)
        row_penalized["consistency_penalty"] = 2.0

        base_res = benchmarks._score_aicodingdaily_row(row_base)
        pen_res = benchmarks._score_aicodingdaily_row(row_penalized)
        self.assertIsNotNone(base_res)
        self.assertIsNotNone(pen_res)
        self.assertLess(pen_res["coding"], base_res["coding"])
        self.assertLess(pen_res["agent"], base_res["agent"])
        self.assertLess(pen_res["edge"], base_res["edge"])

    def test_fetch_aicodingdaily_mcp_session_sse_opencode_preference_and_claude_alias(self) -> None:
        cursor_ds_row = {
            "model_name": "DeepSeek-V4.1-Flash-1214",
            "harness": "Cursor",
            "total_score": 90.0,
            "consistency_penalty": 0.0,
            "edge_case_score": 20.0,
            "project_scores": {f"p{i}": 10.0 for i in range(1, 7)},
        }
        opencode_ds_row = {
            "model_name": "DeepSeek-V4.1-Flash-1214",
            "harness": "OpenCode",
            "total_score": 84.88,
            "consistency_penalty": 0.0,
            "edge_case_score": 18.0,
            "project_scores": {f"p{i}": 10.0 for i in range(1, 7)},
        }
        opus_row = {
            "model_name": "Opus 5.6",
            "harness": "Claude Code",
            "total_score": 91.63,
            "consistency_penalty": 0.0,
            "edge_case_score": 20.0,
            "project_scores": {f"p{i}": 10.0 for i in range(1, 7)},
        }

        def mock_post(url: str, payload: dict, headers: dict | None = None, timeout: int = 15):
            method = payload.get("method")
            if method == "initialize":
                return '{"jsonrpc":"2.0","id":1,"result":{}}', {"mcp-session-id": "sess-42"}
            elif method == "tools/call":
                self.assertIsNotNone(headers)
                self.assertIn("Mcp-Session-Id", headers)
                self.assertEqual(headers["Mcp-Session-Id"], "sess-42")
                data_inner = {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({
                                    "rows": [cursor_ds_row, opencode_ds_row, opus_row]
                                }),
                            }
                        ]
                    },
                }
                sse = f"event: message\ndata: {json.dumps(data_inner)}\n"
                return sse, {}
            return "{}", {}

        with mock.patch.object(benchmarks, "_http_post_json_response", side_effect=mock_post):
            scores, err = benchmarks._fetch_aicodingdaily()

        self.assertIsNone(err)
        self.assertIn("deepseek-v4-1-flash-1214", scores)
        self.assertEqual(scores["deepseek-v4-1-flash-1214"]["harness"], "OpenCode")
        self.assertIn("deepseek-v4-1-flash", scores)
        self.assertEqual(scores["deepseek-v4-1-flash"]["harness"], "OpenCode")
        self.assertIn("opus-5-6", scores)
        self.assertIn("claude-opus-5-6", scores)

        with mock.patch.object(benchmarks, "_http_post_json_response", side_effect=RuntimeError("down")):
            scores_err, err_msg = benchmarks._fetch_aicodingdaily()
        self.assertEqual(scores_err, {})
        self.assertIsNotNone(err_msg)
        self.assertIn("RuntimeError", err_msg)

    def test_lookup_public_scores_five_axes_vision_and_reasoning(self) -> None:
        cache = {
            "aa_meta": {"ceilings": {"intel": 50, "eng": 50, "code": 50, "agent": 50, "tb": 60}},
            "aa_models": {},
            "arena_text": {
                "m-vision-ace": 1250.0,
                "m-reason-ace": 1490.0,
                "m-novis": 1400.0,
            },
            "arena_coding": {
                "m-vision-ace": 1250.0,
                "m-reason-ace": 1480.0,
            },
            "arena_hard": {
                "m-vision-ace": 1250.0,
                "m-reason-ace": 1520.0,
                "m-novis": 1400.0,
            },
            "arena_vision": {
                "m-vision-ace": 1490.0,
                "m-reason-ace": 1120.0,
            },
            "aicodingdaily": {
                "m-reason-ace": {
                    "total": 86.0,
                    "coding": 85.0,
                    "agent": 84.0,
                    "edge": 98.0,
                    "penalty": 0.0,
                    "complete": 6,
                    "harness": "OpenCode",
                }
            },
        }

        pub = benchmarks.lookup_public_scores(
            ["openrouter/m-vision-ace", "openrouter/m-reason-ace", "openrouter/m-novis"], cache=cache
        )

        self.assertGreater(pub["openrouter/m-vision-ace"]["pub_vision"], pub["openrouter/m-reason-ace"]["pub_vision"])
        self.assertGreater(pub["openrouter/m-reason-ace"]["pub_reasoning"], pub["openrouter/m-vision-ace"]["pub_reasoning"])
        self.assertEqual(pub["openrouter/m-novis"]["pub_vision"], pub["openrouter/m-novis"]["pub_general"])

        reason_row = pub["openrouter/m-reason-ace"]
        reason_sources = reason_row["sources"]
        self.assertTrue(any(s.startswith("ArenaCode:") for s in reason_sources))
        self.assertTrue(any(s.startswith("ArenaHard:") for s in reason_sources))
        self.assertTrue(any(s.startswith("VisionArena:") for s in reason_sources))
        self.assertTrue(any(s.startswith("ACD:") for s in reason_sources))
        self.assertEqual(reason_row["arena_coding"], 1480.0)
        self.assertEqual(reason_row["arena_hard"], 1520.0)
        self.assertEqual(reason_row["arena_vision"], 1120.0)
        self.assertEqual(reason_row["acd_total"], 86.0)
        self.assertEqual(reason_row["acd_coding"], 85.0)
        self.assertEqual(reason_row["acd_agent"], 84.0)
        self.assertEqual(reason_row["acd_edge"], 98.0)
        self.assertEqual(reason_row["acd_penalty"], 0.0)
        self.assertEqual(reason_row["acd_harness"], "OpenCode")

    def test_symbiosis_and_vision_axis_propagation(self) -> None:
        self.assertEqual(symbiosis._model_score("p/m", {"p/m": {"pub_reasoning": 0.91}}, None), 0.91)

        cache = {"aa_meta": {"ceilings": {}}, "aa_models": {}}
        pub = benchmarks.lookup_public_scores(["unmatched/model"], cache=cache)
        unmatched = pub["unmatched/model"]
        self.assertLessEqual(unmatched["pub_reasoning"], 0.50)
        self.assertLessEqual(unmatched["pub_vision"], 0.50)


if __name__ == "__main__":
    unittest.main()
