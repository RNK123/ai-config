import importlib.util
import gzip
import hashlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
REPO_ROOT = Path(__file__).resolve().parent.parent
WRAPPER = REPO_ROOT / "bin" / "blood-browser"


def _load_module(name):
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


apply_config = _load_module("apply-config")


def _have_bwrap():
    return shutil.which("bwrap") is not None


class BloodBrowserWrapperTests(unittest.TestCase):
    def test_wrapper_exists_executable_and_valid_bash(self):
        self.assertTrue(WRAPPER.is_file())
        self.assertTrue(os.access(WRAPPER, os.X_OK))
        res = subprocess.run(["bash", "-n", str(WRAPPER)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_missing_binary_fails_closed(self):
        env = dict(os.environ)
        env["BLOOD_BROWSER_BIN"] = "/nonexistent/blood-browser"
        res = subprocess.run([str(WRAPPER)], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 127)

    @unittest.skipUnless(_have_bwrap(), "bwrap not available")
    def test_bwrap_sandbox_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            secret = tmp / "secret.txt"
            secret.write_text("CANARY")
            fake_home = tmp / "fake-home"
            gemini_dir = fake_home / ".gemini" / "config"
            gemini_dir.mkdir(parents=True, exist_ok=True)
            gemini_file = gemini_dir / "free-router.env"
            gemini_file.write_text("SECRET=1")
            self.addCleanup(lambda: gemini_file.unlink(missing_ok=True))

            fake = tmp / "fake-bb"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                "python3 -c \"import json,os; print(json.dumps({"
                "'has_opencode_go': os.environ.get('OPENCODE_GO_API_KEY'),"
                "'has_openrouter': os.environ.get('OPENROUTER_API_KEY'),"
                "'has_ld_preload': os.environ.get('LD_PRELOAD'),"
                "'home': os.environ.get('HOME'),"
                "'https_proxy': os.environ.get('HTTPS_PROXY'),"
                "'token': os.environ.get('BLOOD_BROWSER_TOKEN'),"
                "'secret_exists': __import__('os').path.exists('/host/secret.txt') if False else __import__('os').path.exists('/tmp/bb-secret-check'),"
                "}))\"\n"
                "echo \"HOME=$HOME\"\n"
                "echo \"HTTPS_PROXY=$HTTPS_PROXY\"\n"
                "echo \"BLOOD_BROWSER_TOKEN=$BLOOD_BROWSER_TOKEN\"\n"
                "test ! -e /tmp/bb-secret-canary 2>/dev/null; echo \"canary_rc=$?\"\n"
                "if [ -e \"$HOME/../../..\" ]; then :; fi\n"
                "echo \"opencode_go=${OPENCODE_GO_API_KEY:-<absent>}\"\n"
                "echo \"openrouter=${OPENROUTER_API_KEY:-<absent>}\"\n"
                "echo \"ld_preload=${LD_PRELOAD:-<absent>}\"\n"
                "if [ -r \"$HOME/../secret.txt\" ]; then echo \"canary_readable=yes\"; else echo \"canary_readable=no\"; fi\n"
                "if [ -r \"$HOME/.gemini/config/free-router.env\" ]; then echo \"host_secret_readable=yes\"; else echo \"host_secret_readable=no\"; fi\n"
            )
            fake.chmod(0o755)

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["BLOOD_BROWSER_BIN"] = str(fake)
            env["OPENCODE_GO_API_KEY"] = "leaked_secret"
            env["OPENROUTER_API_KEY"] = "leaked_or"
            env["HTTPS_PROXY"] = "http://127.0.0.1:8888"
            env["BLOOD_BROWSER_TOKEN"] = "tok123"
            env["BLOOD_BROWSER_SECRET_CANARY"] = str(secret)

            res = subprocess.run([str(WRAPPER)], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = res.stdout
            self.assertIn("opencode_go=<absent>", out)
            self.assertIn("openrouter=<absent>", out)
            self.assertIn("ld_preload=<absent>", out)
            self.assertIn("HOME=/tmp/bb-home", out)
            self.assertIn("HTTPS_PROXY=http://127.0.0.1:8888", out)
            self.assertIn("BLOOD_BROWSER_TOKEN=tok123", out)
            self.assertIn("canary_readable=no", out)
            self.assertIn("host_secret_readable=no", out)

    @unittest.skipUnless(_have_bwrap(), "bwrap not available")
    def test_sandbox_info_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fake = tmp / "fake-bb"
            fake.write_text("#!/usr/bin/env bash\necho 'blood-browser 0.1.6-test'\n")
            fake.chmod(0o755)
            env = dict(os.environ)
            env["BLOOD_BROWSER_BIN"] = str(fake)
            res = subprocess.run([str(WRAPPER), "--sandbox-info"], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            out = res.stdout + res.stderr
            self.assertIn("sandbox=bwrap", out)
            self.assertIn("version=blood-browser 0.1.6-test", out)

    @unittest.skipUnless(_have_bwrap(), "bwrap not available")
    def test_output_file_marshalling_single_and_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            host_dir = tmp / "host"
            host_dir.mkdir()
            payload = b"PAYLOADBYTES"
            fake = tmp / "fake-bb"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                "for a in \"$@\"; do\n"
                "  case \"$a\" in\n"
                "    -o) shift; p=\"$1\"; shift;;\n"
                "    --output=*) p=\"${a#--output=}\";;\n"
                "    --print-to-pdf=*) p=\"${a#--print-to-pdf=}\";;\n"
                "  esac\n"
                "done\n"
                "if [ \"${1:-}\" = \"-\" ] 2>/dev/null; then :; fi\n"
                "# detect -o -\n"
                "for a in \"$@\"; do if [ \"$a\" = \"-\" ]; then echo \"DASH_PASSED\"; echo \"SAW_PATH=-\"; exit 0; fi; done\n"
                "case \"$p\" in\n"
                "  *'{n}'*)\n"
                "    echo -n 'one' > \"${p//\\{n\\}/1}\"\n"
                "    echo -n 'two' > \"${p//\\{n\\}/2}\"\n"
                "    ;;\n"
                "  *)\n"
                "    printf '%s' '" + payload.decode() + "' > \"$p\"\n"
                "    ;;\n"
                "esac\n"
                "echo \"SAW_PATH=$p\"\n"
            )
            fake.chmod(0o755)
            env = dict(os.environ)
            env["BLOOD_BROWSER_BIN"] = str(fake)

            # single -o
            target = host_dir / "shot.png"
            res = subprocess.run([str(WRAPPER), "-o", str(target)], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertEqual(target.read_bytes(), payload)
            self.assertIn("/out/", res.stdout + res.stderr)

            # pattern
            res = subprocess.run([str(WRAPPER), f"--output={host_dir}/page-{{n}}.png"], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertEqual((host_dir / "page-1.png").read_bytes(), b"one")
            self.assertEqual((host_dir / "page-2.png").read_bytes(), b"two")

            # pdf
            res = subprocess.run([str(WRAPPER), f"--print-to-pdf={host_dir}/doc.pdf"], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertEqual((host_dir / "doc.pdf").read_bytes(), payload)

            # dash
            res = subprocess.run([str(WRAPPER), "-o", "-"], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("SAW_PATH=-", res.stdout)

            # symlink refused
            link = host_dir / "link.png"
            link.symlink_to(host_dir / "real.png")
            res = subprocess.run([str(WRAPPER), "-o", str(link)], capture_output=True, text=True, env=env)
            self.assertNotEqual(res.returncode, 0)

            # missing parent refused
            res = subprocess.run([str(WRAPPER), "-o", str(host_dir / "no_such_dir" / "shot.png")], capture_output=True, text=True, env=env)
            self.assertNotEqual(res.returncode, 0)

            # staging symlink escape refused
            escape_fake = tmp / "escape-fake"
            escape_fake.write_text("#!/usr/bin/env bash\np=\"${2:-}\"\nln -s /etc/hosts \"$p\"\n")
            escape_fake.chmod(0o755)
            env2 = dict(env)
            env2["BLOOD_BROWSER_BIN"] = str(escape_fake)
            res = subprocess.run([str(WRAPPER), "-o", str(host_dir / "evil.png")], capture_output=True, text=True, env=env2)
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse((host_dir / "evil.png").exists())

    @unittest.skipUnless(_have_bwrap(), "bwrap not available")
    def test_readonly_input_marshalling_only_exposes_target_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            d = tmp / "dir"
            d.mkdir()
            (d / "good.js").write_text("ok")
            (d / "sibling-secret.txt").write_text("SECRET")
            fake = tmp / "fake-bb"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                "for a in \"$@\"; do\n"
                "  case \"$a\" in\n"
                "    run) ;;\n"
                "    --ca-file) shift; p=\"$1\";;\n"
                "  esac\n"
                "  case \"$a\" in run) shift; p=\"$1\";; esac\n"
                "done\n"
                "# find run arg\n"
                "args=(\"$@\")\n"
                "i=0\n"
                "target=\"\"\n"
                "ca=\"\"\n"
                "while [ $i -lt ${#args[@]} ]; do\n"
                "  if [ \"${args[$i]}\" = \"run\" ]; then target=\"${args[$((i+1))]}\"; fi\n"
                "  if [ \"${args[$i]}\" = \"--ca-file\" ]; then ca=\"${args[$((i+1))]}\"; fi\n"
                "  i=$((i+1))\n"
                "done\n"
                "for p in \"$target\" \"$ca\"; do\n"
                "  if [ -r \"$p\" ]; then echo \"READABLE=$p\"; else echo \"UNREADABLE=$p\"; fi\n"
                "  parent=$(dirname \"$p\")\n"
                "  if ls \"$parent\" 2>/dev/null | grep -q sibling-secret; then echo \"LEAK_IN_PARENT=$parent\"; else echo \"NO_LEAK=$parent\"; fi\n"
                "  if [ -r \"$parent/../sibling-secret.txt\" ] 2>/dev/null || [ -r \"/input/../sibling-secret.txt\" ] 2>/dev/null; then echo \"SIBLING_READABLE=yes\"; else echo \"SIBLING_READABLE=no\"; fi\n"
                "done\n"
            )
            fake.chmod(0o755)
            env = dict(os.environ)
            env["BLOOD_BROWSER_BIN"] = str(fake)
            res = subprocess.run([str(WRAPPER), "run", str(d / "good.js"), "--ca-file", str(d / "good.js")], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = res.stdout + res.stderr
            self.assertIn("READABLE=", out)
            self.assertIn("NO_LEAK=", out)
            self.assertIn("SIBLING_READABLE=no", out)

    @unittest.skipUnless(_have_bwrap(), "bwrap not available")
    def test_blocked_broad_fs_flags_fail_closed(self):
        for flag in [
            "--allow-local-files",
            "--user-data-dir /tmp",
            "--download-dir=/tmp",
            "--cookie-jar /tmp/c.json",
            "--secret-service foo=https://example.com",
            "--secret-service=foo=https://example.com",
        ]:
            env = dict(os.environ)
            env["BLOOD_BROWSER_BIN"] = "/bin/true"
            cmd = [str(WRAPPER)] + flag.split()
            res = subprocess.run(cmd, capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 2, flag)
            self.assertIn("--unsafe-no-sandbox", res.stderr + res.stdout)

    def test_no_net_with_unsafe_flag_rejected(self):
        env = dict(os.environ)
        env["BLOOD_BROWSER_BIN"] = "/bin/true"
        res = subprocess.run([str(WRAPPER), "--no-net", "--unsafe-no-sandbox"], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 2)

    def test_apply_config_gzip_libexec_verified_install_and_sha_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            home = tmp / "home"
            home.mkdir()
            data = b"dummy binary bytes"
            gz = tmp / "bb.gz"
            with open(gz, "wb") as f:
                with gzip.GzipFile(fileobj=f, mode="wb") as gzout:
                    gzout.write(data)
            digest = hashlib.sha256(gz.read_bytes()).hexdigest()

            def fake_urlopen(url, *args, **kwargs):
                return open(gz, "rb")

            # valid install
            with mock.patch.object(apply_config, "HOME", home), \
                 mock.patch.object(apply_config, "DEVTOOL_SHA256", {"blood-browser": digest}, create=True), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                tr = apply_config.Tracker(dry_run=False, no_backup=True)
                apply_config._install_release_tool("blood-browser", "https://example.invalid/bb.gz", "gzip-libexec", tr)
                dst = home / ".local" / "libexec" / "blood-browser" / "blood-browser"
                self.assertTrue(dst.is_file())
                self.assertEqual(dst.read_bytes(), data)
                self.assertTrue(os.access(dst, os.X_OK))
                self.assertEqual(getattr(tr, "created", 0), 1)

            # re-run detects existing
            with mock.patch.object(apply_config, "HOME", home), \
                 mock.patch.object(apply_config, "DEVTOOL_SHA256", {"blood-browser": digest}, create=True), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
                apply_config._install_release_tool("blood-browser", "https://example.invalid/bb.gz", "gzip-libexec", tr2)
                self.assertEqual(getattr(tr2, "unchanged", 0), 1)

            # wrong sha fails
            with mock.patch.object(apply_config, "HOME", home), \
                 mock.patch.object(apply_config, "DEVTOOL_SHA256", {"blood-browser": "0" * 64}, create=True), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                # remove installed binary to force install attempt
                (home / ".local" / "libexec" / "blood-browser" / "blood-browser").unlink(missing_ok=True)
                tr3 = apply_config.Tracker(dry_run=False, no_backup=True)
                apply_config._install_release_tool("blood-browser", "https://example.invalid/bb.gz", "gzip-libexec", tr3)
                self.assertTrue(tr3.errors)
                dst = home / ".local" / "libexec" / "blood-browser" / "blood-browser"
                self.assertFalse(dst.exists())

    def test_apply_config_blood_cli_devtools_pinned_and_tar_install(self):
        import io, tarfile

        blood_clis = ("uq", "bgrep", "bfd", "bjq", "bdu")
        for tool in blood_clis:
            self.assertIn(tool, apply_config.DEVTOOL_RELEASES)
            url, kind = apply_config.DEVTOOL_RELEASES[tool]
            self.assertEqual(kind, "tar.gz")
            self.assertTrue(url.startswith("https://"))
            digest = apply_config.DEVTOOL_SHA256.get(tool, "")
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            home = tmp / "home"
            home.mkdir()
            tgz = tmp / "uq.tar.gz"
            payload = b"#!/bin/sh\necho ok\n"
            with tarfile.open(tgz, "w:gz") as tf:
                ti = tarfile.TarInfo("uq")
                ti.size = len(payload)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(payload))
            good_sha = hashlib.sha256(tgz.read_bytes()).hexdigest()

            def fake_urlopen(url, *args, **kwargs):
                return open(tgz, "rb")

            with mock.patch.object(apply_config, "HOME", home), \
                 mock.patch.object(apply_config, "DEVTOOL_SHA256", {"uq": good_sha}), \
                 mock.patch("shutil.which", return_value=None), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                tr = apply_config.Tracker(dry_run=False, no_backup=True)
                apply_config._install_release_tool("uq", "https://example.invalid/uq.tar.gz", "tar.gz", tr)
                dst = home / ".local/bin/uq"
                self.assertTrue(dst.is_file() and os.access(dst, os.X_OK))
                self.assertEqual(dst.read_bytes(), payload)
                self.assertEqual(tr.created, 1)

            with mock.patch.object(apply_config, "HOME", home), \
                 mock.patch.object(apply_config, "DEVTOOL_SHA256", {"uq": "0" * 64}), \
                 mock.patch("shutil.which", return_value=None), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                (home / ".local/bin/uq").unlink()
                tr_bad = apply_config.Tracker(dry_run=False, no_backup=True)
                apply_config._install_release_tool("uq", "https://example.invalid/uq.tar.gz", "tar.gz", tr_bad)
                self.assertTrue(tr_bad.errors)
                self.assertFalse((home / ".local/bin/uq").exists())


if __name__ == "__main__":
    unittest.main()
