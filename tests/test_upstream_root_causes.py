import io
import importlib.machinery
import importlib.util
import json
import signal
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch, MagicMock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "free-router" / "src"))

import go_sync
import symbiosis
import server
import router


class TestGoActiveFallbackOrdering(unittest.TestCase):
    def test_prefer_go_head_when_go_active(self):
        items = ["opencode/hy4-flash-free", "opencode/nemotron-3.5-super-vl-free", "tokenlab/Qwen4-35B-A3B", "opencode-go/glm-5.3", "opencode/big-pickle"]
        got = go_sync.prefer_go_head_when_go_active("OPENCODE_FALLBACK_MODELS", items, go_active=True)
        self.assertEqual(got, ["tokenlab/Qwen4-35B-A3B", "opencode-go/glm-5.3", "opencode/hy4-flash-free", "opencode/nemotron-3.5-super-vl-free", "opencode/big-pickle"])

    def test_go_active_false_preserves_order(self):
        items = ["a", "b", "c"]
        self.assertEqual(go_sync.prefer_go_head_when_go_active("OPENCODE_FALLBACK_MODELS", items, go_active=False), items)

    def test_deduplicates_repeated_entries(self):
        items = ["x", "x", "y", "x", "y"]
        got = go_sync.prefer_go_head_when_go_active("OPENCODE_FALLBACK_MODELS", items, go_active=True)
        self.assertEqual(got, ["x", "y"])


class TestSymbiosis402AndRuntimeDemotions(unittest.TestCase):
    def test_load_blocked_402_state(self):
        now = 1000.0
        state = {
            "provider_cooldowns": {
                "apinex": {"until": now + 100, "reason": "http_402"},
                "expired": {"until": now - 1, "reason": "http_402"},
            },
            "provider_402_models": {
                "apinex": {"apinex/free/claude-opus-4.6": now - 10},
            },
        }
        providers, models = symbiosis._load_blocked_402_state(state, now=now)
        self.assertEqual(providers, {"apinex"})
        self.assertEqual(models, {"apinex/free/claude-opus-4.6"})

    def test_generate_dynamic_routes_excludes_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "dynamic-routes.json"
            meta = {
                "apinex/free/claude-opus-4.6": {"provider": "apinex", "id": "free/claude-opus-4.6", "paid": False},
                "infron/deepseek/deepseek-v4.1-flash:free": {"provider": "infron", "id": "deepseek/deepseek-v4.1-flash:free", "paid": False},
            }
            state = {
                "provider_cooldowns": {"apinex": {"until": 9999999999, "reason": "http_402"}},
            }
            symbiosis.generate_dynamic_routes({}, meta, {}, {}, output_path=out, dry_run=False, router_state=state)
            payload = json.loads(out.read_text())
            self.assertNotIn("apinex/free/claude-opus-4.6", payload["free_routes"])
            self.assertIn("infron/deepseek/deepseek-v4.1-flash:free", payload["free_routes"])

    def test_refresh_data_driven_demotions_runtime_degraded(self):
        with tempfile.TemporaryDirectory() as td:
            demotions_path = Path(td) / "model-demotions.json"
            profiles = {"m": {"runtime_degraded": True, "runtime_total": 10, "runtime_err_rate": 0.90}}
            demoted = symbiosis.refresh_data_driven_demotions(
                profiles=profiles,
                state_path=demotions_path,
                persist=True,
            )
            self.assertIn("m", demoted)
            saved = json.loads(demotions_path.read_text())
            self.assertEqual(saved["models"]["m"]["reason"], "runtime-degraded")

    def test_invalidate_stale_demotions_runtime(self):
        state = {"m": {"reason": "runtime-degraded", "demoted_at": 1.0}}
        prof = {"runtime_degraded": True}
        kept, cleared, _ = symbiosis.invalidate_stale_demotions(state, profiles={"m": prof}, now=2.0)
        self.assertIn("m", kept)
        self.assertEqual(cleared, [])

        prof2 = {"runtime_degraded": False, "runtime_total": 5}
        kept2, cleared2, _ = symbiosis.invalidate_stale_demotions(state, profiles={"m": prof2}, now=2.0)
        self.assertNotIn("m", kept2)
        self.assertIn("m", cleared2)


class TestServerStopSequencesAndPrompts(unittest.TestCase):
    def test_supports_openai_stop_param(self):
        for m in ("o1", "o3-mini", "o4-mini", "gpt-5.4-nano", "vercel/openai/gpt-5.4-nano"):
            self.assertFalse(server._supports_openai_stop_param(m))
        for m in ("beam-contributor", "deepseek-v4.1-flash", "gemini-3.1-flash-lite-preview"):
            self.assertTrue(server._supports_openai_stop_param(m))

    def _http_response(self, body):
        resp = MagicMock()
        resp.status = 200
        resp.headers = {}
        resp.read.side_effect = io.BytesIO(body.encode()).read
        ctx = MagicMock()
        ctx.__enter__.return_value = resp
        ctx.__exit__.return_value = False
        return ctx

    def test_call_openai_once_stop_payload(self):
        body = '{"choices":[{"message":{"content":"ok"}}]}'
        with patch.object(server, "_pooled_urlopen", return_value=self._http_response(body)) as mocked:
            server._call_openai_once("http://example.com/v1", "key", "deepseek-v4.1-flash", [{"role": "user", "content": "hi"}], 10, 10)
            req = mocked.call_args[0][0]
            payload = json.loads(req.data.decode())
            self.assertEqual(payload["stop"], list(server._LEAKED_XML_STOP_SEQUENCES))

        with patch.object(server, "_pooled_urlopen", return_value=self._http_response(body)) as mocked:
            server._call_openai_once("http://example.com/v1", "key", "openai/gpt-5.4-nano", [{"role": "user", "content": "hi"}], 10, 10)
            req = mocked.call_args[0][0]
            payload = json.loads(req.data.decode())
            self.assertNotIn("stop", payload)

    def test_call_openai_once_http400_retry(self):
        body = '{"choices":[{"message":{"content":"ok"}}]}'
        err = urllib.error.HTTPError("http://example.com/v1", 400, "Bad Request", {}, io.BytesIO(b'{"error":"stop is not supported"}'))
        responses = [err, self._http_response(body)]
        with patch.object(server, "_pooled_urlopen", side_effect=responses) as mocked:
            out = server._call_openai_once("http://example.com/v1", "key", "deepseek-v4.1-flash", [{"role": "user", "content": "hi"}], 10, 10)
        self.assertEqual(out, "ok")
        first = json.loads(mocked.call_args_list[0][0][0].data.decode())
        second = json.loads(mocked.call_args_list[1][0][0].data.decode())
        self.assertIn("stop", first)
        self.assertNotIn("stop", second)

    def test_call_anthropic_once_stop_sequences(self):
        body = '{"content":[{"type":"text","text":"ok"}]}'
        with patch.object(server, "_pooled_urlopen", return_value=self._http_response(body)) as mocked:
            server._call_anthropic_once("http://example.com", "key", "m", [{"role": "user", "content": "hi"}], 10, 10)
            req = mocked.call_args[0][0]
            payload = json.loads(req.data.decode())
            self.assertEqual(payload["stop_sequences"], list(server._LEAKED_XML_STOP_SEQUENCES))

        err = urllib.error.HTTPError("http://example.com", 400, "Bad Request", {}, io.BytesIO(b'{"error":"stop_sequences unsupported"}'))
        with patch.object(server, "_pooled_urlopen", side_effect=[err, self._http_response(body)]) as mocked:
            out = server._call_anthropic_once("http://example.com", "key", "m", [{"role": "user", "content": "hi"}], 10, 10)
        self.assertEqual(out, "ok")
        first = json.loads(mocked.call_args_list[0][0][0].data.decode())
        second = json.loads(mocked.call_args_list[1][0][0].data.decode())
        self.assertIn("stop_sequences", first)
        self.assertNotIn("stop_sequences", second)

    def test_handle_tool_call_prompts(self):
        import inspect
        src = inspect.getsource(server.handle_tool_call)
        self.assertIn("Never emit <think> blocks", src)
        self.assertIn("</rfl:", src)


class TestCliShutdownSignalForwarding(unittest.TestCase):
    def _load_cli(self):
        loader = importlib.machinery.SourceFileLoader("free_router_cli", str(ROOT / "free-router" / "bin" / "free-router"))
        spec = importlib.util.spec_from_loader("free_router_cli", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_forwarding(self):
        mod = self._load_cli()
        fake_server = MagicMock()
        fake_server._handle_shutdown_signal.side_effect = SystemExit(128 + signal.SIGTERM)
        with patch.dict(sys.modules, {"server": fake_server}):
            with self.assertRaises(SystemExit) as ctx:
                mod._handle_cli_shutdown_signal(signal.SIGTERM, None)
            self.assertEqual(ctx.exception.code, 128 + signal.SIGTERM)
            fake_server._handle_shutdown_signal.assert_called_once_with(signal.SIGTERM, None)

        with patch.dict(sys.modules):
            sys.modules.pop("server", None)
            with self.assertRaises(SystemExit) as ctx:
                mod._handle_cli_shutdown_signal(signal.SIGTERM, None)
            self.assertEqual(ctx.exception.code, 128 + signal.SIGTERM)

    def test_main_registers_handlers(self):
        mod = self._load_cli()
        with patch("signal.signal") as sig, patch.object(mod, "build_parser", return_value=MagicMock(parse_args=MagicMock(return_value=MagicMock()))):
            try:
                mod.main()
            except SystemExit:
                pass
            calls = {c.args[0]: c.args[1] for c in sig.call_args_list}
            self.assertEqual(calls[signal.SIGTERM], mod._handle_cli_shutdown_signal)
            self.assertEqual(calls[signal.SIGINT], mod._handle_cli_shutdown_signal)


if __name__ == "__main__":
    unittest.main()
