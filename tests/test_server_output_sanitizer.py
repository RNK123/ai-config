import sys
import io
import unittest
import tempfile
import json
import os
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router" / "src"))

import server
import optimize


class TestServerOutputSanitizer(unittest.TestCase):
    def test_sanitize_strips_single_and_multiple_think_blocks(self):
        text = "<think>r1</think><think>r2</think>Clean answer"
        self.assertEqual(server.sanitize_model_output(text), "Clean answer")

    def test_sanitize_strips_thinking_and_thought_blocks(self):
        text = "<thinking>plan</thinking><thought>x</thought>Final"
        self.assertEqual(server.sanitize_model_output(text), "Final")

    def test_sanitize_case_insensitive_multiline(self):
        text = "<think>\nline1\nline2\n</think>Answer"
        self.assertEqual(server.sanitize_model_output(text), "Answer")

    def test_sanitize_unclosed_leading_think_returns_empty(self):
        self.assertEqual(server.sanitize_model_output("<think>truncated reasoning"), "")

    def test_sanitize_strip_think_false_leaves_think(self):
        out = server.sanitize_model_output("<think>x</think>Answer</rfl:parameter>", strip_think=False)
        self.assertEqual(out, "<think>x</think>Answer")

    def test_sanitize_strips_trailing_leaked_tokens(self):
        tokens = [
            "</rfl:parameter>", "</parameter>", "</rfl:invoke>", "</antml:invoke>",
            "</antml:function_calls>", "</tool_call>", "<|im_end|>", "<|eot_id|>",
            "<｜end▁of▁sentence｜>",
        ]
        for tok in tokens:
            self.assertEqual(server.sanitize_model_output(f"Answer{tok}"), "Answer")
        self.assertEqual(server.sanitize_model_output(f"Answer{tokens[0]}{tokens[3]}"), "Answer")

    def test_sanitize_preserves_middle_code_html_xml(self):
        text = "before <div>ok</div> code\nx = 1\n<script>y</script> after"
        self.assertEqual(server.sanitize_model_output(text), text)

    def test_is_corrupted_tool_xml_output_true(self):
        for text in ["", "   ", '<rfl:invoke name="bash">', '<antml:invoke name="x">', "<antml:function_calls>", "<function_calls>", "<tool_call>"]:
            self.assertTrue(server._is_corrupted_tool_xml_output(text))

    def test_is_corrupted_tool_xml_output_false(self):
        for text in ["normal text", "# md", '{"a":1}', "print(1)", "<div>hello</div>"]:
            self.assertFalse(server._is_corrupted_tool_xml_output(text))

    def _fake_proc(self, stdout):
        proc = MagicMock()
        proc.communicate.return_value = (stdout, "")
        proc.returncode = 0
        proc.poll.return_value = 0
        return proc

    def test_run_opencode_once_clean(self):
        stdout = '{"type":"text","part":{"text":"Answer</rfl:parameter>"}}\n'
        with patch("subprocess.Popen", return_value=self._fake_proc(stdout)):
            out = server._run_opencode_once("opencode", "tokenlab/foo", "p", "/tmp", False, 10)
        self.assertEqual(out, "Answer")

    def test_run_opencode_once_corrupted_raises(self):
        stdout = '{"type":"text","part":{"text":"<rfl:invoke name=\\"bash\\">"}}\n'
        with patch("subprocess.Popen", return_value=self._fake_proc(stdout)):
            with self.assertRaises(server.LLMCallError) as ctx:
                server._run_opencode_once("opencode", "tokenlab/foo", "p", "/tmp", False, 10)
        self.assertEqual(ctx.exception.kind, "degenerate")

    def test_run_opencode_once_unclosed_think_raises(self):
        stdout = '{"type":"text","part":{"text":"<think>truncated"}}\n'
        with patch("subprocess.Popen", return_value=self._fake_proc(stdout)):
            with self.assertRaises(server.LLMCallError) as ctx:
                server._run_opencode_once("opencode", "tokenlab/foo", "p", "/tmp", False, 10)
        self.assertEqual(ctx.exception.kind, "degenerate")

    def _http_response(self, body):
        resp = MagicMock()
        resp.status = 200
        resp.headers = {"Content-Type": "application/json"}
        resp.read.side_effect = io.BytesIO(body.encode()).read
        ctx = MagicMock()
        ctx.__enter__.return_value = resp
        ctx.__exit__.return_value = False
        return ctx

    def test_call_openai_once_clean(self):
        body = '{"choices":[{"message":{"content":"<think>reasoning</think>Final answer</rfl:parameter>"}}]}'
        with patch("server._pooled_urlopen", return_value=self._http_response(body)):
            out = server._call_openai_once("http://example.com/v1", "key", "m", [{"role":"user","content":"hi"}], 10, 10)
        self.assertEqual(out, "Final answer")

    def test_call_openai_once_corrupted_raises(self):
        body = '{"choices":[{"message":{"content":"<tool_call>{\\"name\\":\\"x\\"}"}}]}'
        with patch("server._pooled_urlopen", return_value=self._http_response(body)):
            with self.assertRaises(server.LLMCallError) as ctx:
                server._call_openai_once("http://example.com/v1", "key", "m", [{"role":"user","content":"hi"}], 10, 10)
        self.assertEqual(ctx.exception.kind, "degenerate")

    def test_call_anthropic_once_clean(self):
        body = '{"content":[{"type":"text","text":"<thinking>plan</thinking>Clean reply<|eot_id|>"}]}'
        with patch("server._pooled_urlopen", return_value=self._http_response(body)):
            out = server._call_anthropic_once("http://example.com", "key", "m", [{"role":"user","content":"hi"}], 10, 10)
        self.assertEqual(out, "Clean reply")

    def test_call_anthropic_once_corrupted_raises(self):
        body = '{"content":[{"type":"text","text":"<antml:invoke name=\\"x\\">"}]}'
        with patch("server._pooled_urlopen", return_value=self._http_response(body)):
            with self.assertRaises(server.LLMCallError) as ctx:
                server._call_anthropic_once("http://example.com", "key", "m", [{"role":"user","content":"hi"}], 10, 10)
        self.assertEqual(ctx.exception.kind, "degenerate")

    def test_free_write_draft_clean(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "draft.py"
            with patch("server.call_llm", return_value=("```\nprint('hi')\n```</rfl:parameter>", "m")):
                res = server.handle_tool_call("free_write_draft", {"output_path": str(out), "instruction": "x"}, mcp_transport=False)
            self.assertFalse(res.get("isError"))
            self.assertEqual(out.read_text(), "print('hi')\n")

    def test_free_write_draft_corrupted_no_write(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "draft.py"
            with patch("server.call_llm", return_value=("<rfl:invoke name=\"write\">", "m")):
                res = server.handle_tool_call("free_write_draft", {"output_path": str(out), "instruction": "x"}, mcp_transport=False)
            self.assertTrue(res.get("isError"))
            self.assertFalse(out.exists())


class TestOptimizeRegressions(unittest.TestCase):
    def test_build_model_metadata_modalities_image_insert(self):
        data = {"provider": {"infron": {"models": {"deepseek/deepseek-v4.1-flash:free": {"modalities": {"input": ["text", "image"]}}}}}}
        meta = optimize._build_model_metadata(data, [], [])
        self.assertTrue(meta["infron/deepseek/deepseek-v4.1-flash:free"]["vision"])

    def test_build_model_metadata_modalities_image_update(self):
        data = {"provider": {"infron": {"models": {"deepseek/deepseek-v4.1-flash:free": {"modalities": {"input": ["text", "image"]}}}}}}
        # seed existing entry via cordis with vision false
        cordis = [{"id": "llm-pi-ai", "config": {"providers": {"infron": {"models": [{"id": "deepseek/deepseek-v4.1-flash:free", "contextWindow": 1000, "input": ["text"]}]}}}}]
        meta = optimize._build_model_metadata(data, cordis, [])
        self.assertTrue(meta["infron/deepseek/deepseek-v4.1-flash:free"]["vision"])

    def test_heal_vision_excludes_zen_even_all_nonzen_degraded(self):
        opencode_data = {"model": "opencode-go/x", "agents": {"vision": {"model": "opencode/muse-ember-1.1-free"}}, "provider": {}}
        meta = {
            "infron/deepseek/deepseek-v4.1-flash:free": {"provider": "infron", "id": "deepseek/deepseek-v4.1-flash:free", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
            "opencode/muse-ember-1.1-free": {"provider": "opencode", "id": "muse-ember-1.1-free", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {"provider": "requesty", "id": "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
        }
        profiles = {
            "infron/deepseek/deepseek-v4.1-flash:free": {"overall": 0.2, "coding": 0.2, "agent": 0.2, "analyze": 0.2, "avg_latency_s": 5.0, "consecutive_failures": 2, "latest_ok": False, "status": "unhealthy", "runtime_degraded": True},
            "opencode/muse-ember-1.1-free": {"overall": 0.95, "coding": 0.95, "agent": 0.9, "analyze": 0.9, "avg_latency_s": 4.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy"},
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {"overall": 0.85, "coding": 0.85, "agent": 0.8, "analyze": 0.8, "avg_latency_s": 6.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy", "runtime_degraded": True},
        }
        optimize._heal_opencode_agents(opencode_data, meta, profiles, ["opencode/muse-ember-1.1-free"], dry_run=False, go_models=[])
        self.assertNotEqual(opencode_data["agents"]["vision"]["model"], "opencode/muse-ember-1.1-free")

    def test_heal_vision_drifted_to_zen_heals_back(self):
        opencode_data = {"model": "opencode-go/x", "agents": {"vision": {"model": "opencode/muse-ember-1.1-free"}}, "provider": {}}
        meta = {
            "opencode/muse-ember-1.1-free": {"provider": "opencode", "id": "muse-ember-1.1-free", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {"provider": "requesty", "id": "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
        }
        profiles = {
            "opencode/muse-ember-1.1-free": {"overall": 0.95, "coding": 0.95, "agent": 0.9, "analyze": 0.9, "avg_latency_s": 4.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy"},
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {"overall": 0.85, "coding": 0.85, "agent": 0.8, "analyze": 0.8, "avg_latency_s": 6.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy"},
        }
        optimize._heal_opencode_agents(opencode_data, meta, profiles, ["opencode/muse-ember-1.1-free"], dry_run=False, go_models=[])
        self.assertEqual(opencode_data["agents"]["vision"]["model"], "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning")

    def test_is_broken_primary_profile_zero_score_two_failures(self):
        p = {"overall": 0.0, "consecutive_failures": 2, "latest_ok": False, "status": "unhealthy"}
        self.assertTrue(optimize._is_broken_primary_profile(p))

    def test_select_primaries_excludes_broken_in_fallback(self):
        flint = "opencode/flint-v1.1-free"
        good = "opencode/good-free"
        profiles = {
            flint: {"overall": 0.0, "consecutive_failures": 2, "latest_ok": False, "status": "unhealthy"},
            good: {"overall": 0.9, "consecutive_failures": 0, "latest_ok": True, "status": "healthy", "runtime_degraded": False},
        }
        out = optimize._select_primaries([flint, good], profiles, lambda p: 0.9, min_count=1)
        self.assertNotIn(flint, out)
        self.assertIn(good, out)

    def test_optimize_configs_evicts_broken_zen(self):
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / "free-router.env"
            oc_path = Path(td) / "opencode.json"
            hist_path = Path(td) / "bench-history.json"
            env_path.write_text("OPENCODE_PRIMARY_MODELS=opencode/flint-v1.1-free,opencode/good-free\nOPENCODE_FALLBACK_MODELS=opencode/flint-v1.1-free,opencode/backup-free\n")
            oc_path.write_text(json.dumps({"provider": {}}))
            hist_path.write_text(json.dumps({"runs": [{"timestamp": "t", "models": {
                "opencode/flint-v1.1-free": {"overall": 0.0, "coding": 0.0, "agent": 0.0, "analyze": 0.0, "avg_latency_s": 1.0, "ok_tasks": 0, "total_tasks": 1, "clean_rate": 0.0, "errors": []},
                "opencode/good-free": {"overall": 0.9, "coding": 0.9, "agent": 0.9, "analyze": 0.9, "avg_latency_s": 1.0, "ok_tasks": 1, "total_tasks": 1, "clean_rate": 1.0, "errors": []},
                "opencode/good2-free": {"overall": 0.88, "coding": 0.88, "agent": 0.88, "analyze": 0.88, "avg_latency_s": 1.0, "ok_tasks": 1, "total_tasks": 1, "clean_rate": 1.0, "errors": []},
                "opencode/good3-free": {"overall": 0.86, "coding": 0.86, "agent": 0.86, "analyze": 0.86, "avg_latency_s": 1.0, "ok_tasks": 1, "total_tasks": 1, "clean_rate": 1.0, "errors": []},
                "opencode/backup-free": {"overall": 0.70, "coding": 0.70, "agent": 0.70, "analyze": 0.70, "avg_latency_s": 1.0, "ok_tasks": 1, "total_tasks": 1, "clean_rate": 1.0, "errors": []},
            }}]}))
            with (
                patch.object(optimize, "ENV_FILE", env_path),
                patch.object(optimize, "OPENCODE_JSON", oc_path),
                patch.object(optimize, "HISTORY_PATH", hist_path),
                patch.object(optimize, "CORDIS_YML", Path(td) / "no.yml"),
                patch.object(optimize, "ROUTES_TS", Path(td) / "routes.ts"),
                patch.object(optimize, "_validate_opencode_cli", return_value=(True, "ok")),
                patch("optimize.load_history", return_value=json.loads(hist_path.read_text())),
                patch("opencode_catalog.refresh_opencode_catalog", return_value={}),
                patch("benchmarks.refresh_public_benchmarks", return_value={}),
                patch("router.get_runtime_health", return_value={}),
                patch("qualify.list_opencode_go_models", return_value=[]),
                patch("symbiosis.DYNAMIC_ROUTES_PATH", Path(td) / "dynamic-routes.json"),
                patch("symbiosis.generate_dynamic_routes", return_value={}),
                patch("routes_sync.align_routes_with_opencode", return_value=[]),
            ):
                optimize.optimize_configs(
                    dry_run=False,
                    zen_models=["opencode/flint-v1.1-free", "opencode/good-free", "opencode/good2-free", "opencode/good3-free", "opencode/backup-free"],
                )
            env_text = env_path.read_text()
            self.assertNotIn("opencode/flint-v1.1-free", env_text.split("OPENCODE_PRIMARY_MODELS=", 1)[1].splitlines()[0])
            self.assertNotIn("opencode/flint-v1.1-free", env_text.split("OPENCODE_FALLBACK_MODELS=", 1)[1].splitlines()[0])


if __name__ == "__main__":
    unittest.main()
