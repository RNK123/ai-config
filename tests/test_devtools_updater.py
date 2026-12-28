import gzip
import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_module(name: str):
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


updater = _load_module("update-devtools")
apply_config = _load_module("apply-config")


def _make_tar_gz_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel_path, content in files.items():
            ti = tarfile.TarInfo(name=rel_path)
            ti.size = len(content)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


class FakeHTTPResponse:
    def __init__(self, body: bytes):
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class FetchLatestTests(unittest.TestCase):
    def test_anomaly_schema_relative_and_absolute_urls(self) -> None:
        sha = "a" * 64
        payload = {
            "release": {
                "version": "0.1.9",
                "targets": {
                    "linux-x64": {
                        "url": "/release/bgrep/files/abc/bgrep-0.1.9-linux-x64.tar.gz",
                        "sha256": sha,
                    }
                },
            }
        }
        with mock.patch.object(updater, "_http_json", return_value=payload):
            info = updater.fetch_latest("bgrep", updater.TOOLS["bgrep"])
        self.assertEqual(info["version"], "0.1.9")
        self.assertEqual(info["url"], "https://anoma.ly/release/bgrep/files/abc/bgrep-0.1.9-linux-x64.tar.gz")
        self.assertEqual(info["sha256"], sha)

    def test_anomaly_missing_sha256_fails_closed(self) -> None:
        payload = {
            "release": {
                "version": "0.2.0",
                "targets": {"linux-x64": {"url": "https://anoma.ly/f.tar.gz", "sha256": "not-a-sha"}},
            }
        }
        with mock.patch.object(updater, "_http_json", return_value=payload):
            with self.assertRaises(RuntimeError):
                updater.fetch_latest("bgrep", updater.TOOLS["bgrep"])

    def test_github_asset_digest_preferred(self) -> None:
        sha = "b" * 64
        gh = {
            "tag_name": "v0.4.0",
            "html_url": "https://github.com/kaumnen/uq/releases/tag/v0.4.0",
            "body": "Minor perf fixes",
            "assets": [
                {
                    "name": "uq_linux_amd64.tar.gz",
                    "browser_download_url": "https://github.com/kaumnen/uq/releases/download/v0.4.0/uq_linux_amd64.tar.gz",
                    "digest": f"sha256:{sha}",
                }
            ],
        }
        with mock.patch.object(updater, "_http_json", return_value=gh):
            info = updater.fetch_latest("uq", updater.TOOLS["uq"])
        self.assertEqual(info["version"], "v0.4.0")
        self.assertEqual(info["sha256"], sha)

    def test_github_checksums_fallback_exact_basename(self) -> None:
        sha = "c" * 64
        other_sha = "d" * 64
        gh = {
            "tag_name": "v0.4.1",
            "assets": [
                {
                    "name": "uq_linux_amd64.tar.gz",
                    "browser_download_url": "https://example.com/uq_linux_amd64.tar.gz",
                },
                {
                    "name": "checksums.txt",
                    "browser_download_url": "https://example.com/checksums.txt",
                },
            ],
        }
        ck_text = (
            f"{other_sha}  not_uq_linux_amd64.tar.gz\n"
            f"{sha}  ./dist/uq_linux_amd64.tar.gz\n"
        )
        with (
            mock.patch.object(updater, "_http_json", return_value=gh),
            mock.patch.object(updater, "_http_text", return_value=ck_text),
        ):
            info = updater.fetch_latest("uq", updater.TOOLS["uq"])
        self.assertEqual(info["sha256"], sha)

    def test_github_missing_sha256_fails_closed(self) -> None:
        gh = {
            "tag_name": "v0.4.2",
            "assets": [
                {
                    "name": "uq_linux_amd64.tar.gz",
                    "browser_download_url": "https://example.com/uq_linux_amd64.tar.gz",
                }
            ],
        }
        with mock.patch.object(updater, "_http_json", return_value=gh):
            with self.assertRaises(RuntimeError):
                updater.fetch_latest("uq", updater.TOOLS["uq"])

    def test_sccache_and_mold_regex_ignore_dist_or_prefixed_assets(self) -> None:
        sha_dist = "1" * 64
        sha_main = "2" * 64
        gh_sccache = {
            "tag_name": "v0.23.0",
            "assets": [
                {
                    "name": "sccache-dist-v0.23.0-x86_64-unknown-linux-musl.tar.gz",
                    "browser_download_url": "https://example.com/sccache-dist.tar.gz",
                    "digest": f"sha256:{sha_dist}",
                },
                {
                    "name": "sccache-v0.23.0-x86_64-unknown-linux-musl.tar.gz",
                    "browser_download_url": "https://example.com/sccache-v0.23.0.tar.gz",
                    "digest": f"sha256:{sha_main}",
                },
            ],
        }
        with mock.patch.object(updater, "_http_json", return_value=gh_sccache):
            info = updater.fetch_latest("sccache", updater.TOOLS["sccache"])
        self.assertEqual(info["asset_name"], "sccache-v0.23.0-x86_64-unknown-linux-musl.tar.gz")
        self.assertEqual(info["sha256"], sha_main)

        gh_mold = {
            "tag_name": "v3.1.0",
            "assets": [
                {
                    "name": "mold-debug-3.1.0-x86_64-linux.tar.gz",
                    "browser_download_url": "https://example.com/mold-debug.tar.gz",
                    "digest": f"sha256:{sha_dist}",
                },
                {
                    "name": "mold-3.1.0-x86_64-linux.tar.gz",
                    "browser_download_url": "https://example.com/mold-3.1.0.tar.gz",
                    "digest": f"sha256:{sha_main}",
                },
            ],
        }
        with mock.patch.object(updater, "_http_json", return_value=gh_mold):
            info_m = updater.fetch_latest("mold", updater.TOOLS["mold"])
        self.assertEqual(info_m["asset_name"], "mold-3.1.0-x86_64-linux.tar.gz")
        self.assertEqual(info_m["sha256"], sha_main)


class SafeExtractionTests(unittest.TestCase):
    def test_safe_extract_zip_rejects_traversal_abs_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "out"
            dest.mkdir()
            for bad_name in ("../escape.txt", "/etc/passwd", "C:drive.txt"):
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    zf.writestr(bad_name, "evil")
                buf.seek(0)
                with zipfile.ZipFile(buf, "r") as zf:
                    with self.assertRaises(ValueError):
                        updater._safe_extract_zip(zf, dest)

            # Symlink member inside zip
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zi = zipfile.ZipInfo("link")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "/etc/passwd")
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf:
                with self.assertRaises(ValueError):
                    updater._safe_extract_zip(zf, dest)

    def test_safe_extract_tar_rejects_traversal_abs_symlink_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "out"
            dest.mkdir()

            def _run_tar(ti: tarfile.TarInfo, payload: bytes = b"") -> None:
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                    if ti.isfile():
                        ti.size = len(payload)
                        tf.addfile(ti, io.BytesIO(payload))
                    else:
                        tf.addfile(ti)
                buf.seek(0)
                with tarfile.open(fileobj=buf, mode="r:gz") as tf:
                    updater._safe_extract_tar(tf, dest)

            for bad_path in ("../escape", "/tmp/abs"):
                ti = tarfile.TarInfo(bad_path)
                with self.assertRaises(ValueError):
                    _run_tar(ti, b"x")

            sym = tarfile.TarInfo("sub/link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "../../outside"
            with self.assertRaises(ValueError):
                _run_tar(sym)

            abs_sym = tarfile.TarInfo("abslink")
            abs_sym.type = tarfile.SYMTYPE
            abs_sym.linkname = "/etc/passwd"
            with self.assertRaises(ValueError):
                _run_tar(abs_sym)

            hl = tarfile.TarInfo("hard")
            hl.type = tarfile.LNKTYPE
            hl.linkname = "../outside"
            with self.assertRaises(ValueError):
                _run_tar(hl)


class StagedSmokeAndRollbackTests(unittest.TestCase):
    def test_failed_smoke_blocks_live_overwrite_and_emits_high_alert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            live_bin = home / ".local/bin/bjq"
            live_bin.parent.mkdir(parents=True, exist_ok=True)
            live_bin.write_bytes(b"#!/bin/sh\necho ORIGINAL_GOOD\n")
            live_bin.chmod(0o755)

            broken_tar = _make_tar_gz_bytes({"bjq": b"#!/bin/sh\nexit 1\n"})
            broken_sha = hashlib.sha256(broken_tar).hexdigest()

            def fake_dl(url: str, dest: Path, **_kw) -> None:
                dest.write_bytes(broken_tar)

            latest = {
                "version": "0.9.9",
                "url": "https://anoma.ly/bjq-0.9.9.tar.gz",
                "sha256": broken_sha,
                "asset_name": "bjq-0.9.9.tar.gz",
                "release_notes": "",
            }
            state = {
                "schema_version": 1,
                "tools": {"bjq": {"version": "0.1.2", "sha256": "0" * 64, "flags": ["--help"]}},
                "watched": {},
                "alerts": [],
                "notified_alert_ids": [],
            }
            with (
                mock.patch.object(updater, "HOME", home),
                mock.patch.object(updater, "STATE_DIR", home / ".local/state/ai-config"),
                mock.patch.object(updater, "STATE_FILE", home / ".local/state/ai-config/devtools-state.json"),
                mock.patch.object(updater, "ADAPT_MD", home / ".local/state/ai-config/devtools-adaptations.md"),
                mock.patch.object(updater, "fetch_latest", return_value=latest),
                mock.patch.object(updater, "_download_file", side_effect=fake_dl),
            ):
                res = updater.update_tool("bjq", updater.TOOLS["bjq"], state, {})

            self.assertEqual(res["status"], "blocked_smoke_failed")
            self.assertEqual(live_bin.read_bytes(), b"#!/bin/sh\necho ORIGINAL_GOOD\n")
            self.assertEqual(state["tools"]["bjq"]["status"], "blocked_smoke_failed")
            high_alerts = [a for a in state["alerts"] if a["severity"] == "high" and a["kind"] == "smoke_test_failed"]
            self.assertEqual(len(high_alerts), 1)

    def test_successful_upgrade_creates_prev_and_rollback_restores(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            live_bin = home / ".local/bin/bjq"
            live_bin.parent.mkdir(parents=True, exist_ok=True)
            old_bytes = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo bjq 0.1.2; else echo 42; fi\n"
            new_bytes = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo bjq 0.1.3; elif [ \"$1\" = \"--help\" ]; then echo \"--help --raw\"; else echo 42; fi\n"
            live_bin.write_bytes(old_bytes)
            live_bin.chmod(0o755)

            new_tar = _make_tar_gz_bytes({"bjq": new_bytes})
            new_sha = hashlib.sha256(new_tar).hexdigest()

            def fake_dl(url: str, dest: Path, **_kw) -> None:
                dest.write_bytes(new_tar)

            latest = {
                "version": "0.1.3",
                "url": "https://anoma.ly/bjq-0.1.3.tar.gz",
                "sha256": new_sha,
                "asset_name": "bjq-0.1.3.tar.gz",
                "release_notes": "",
            }
            state = {
                "schema_version": 1,
                "tools": {"bjq": {"version": "0.1.2", "sha256": "1" * 64, "flags": ["--help"]}},
                "watched": {},
                "alerts": [],
                "notified_alert_ids": [],
            }
            with (
                mock.patch.object(updater, "HOME", home),
                mock.patch.object(updater, "STATE_DIR", home / ".local/state/ai-config"),
                mock.patch.object(updater, "STATE_FILE", home / ".local/state/ai-config/devtools-state.json"),
                mock.patch.object(updater, "ADAPT_MD", home / ".local/state/ai-config/devtools-adaptations.md"),
                mock.patch.object(updater, "fetch_latest", return_value=latest),
                mock.patch.object(updater, "_download_file", side_effect=fake_dl),
            ):
                res = updater.update_tool("bjq", updater.TOOLS["bjq"], state, {})
                self.assertEqual(res["status"], "upgraded")
                self.assertEqual(live_bin.read_bytes(), new_bytes)
                self.assertEqual((home / ".local/bin/bjq.prev").read_bytes(), old_bytes)

                rb = updater.rollback_tool("bjq", state)
                self.assertEqual(rb["status"], "rolled_back")
                self.assertEqual(live_bin.read_bytes(), old_bytes)
                self.assertEqual(state["tools"]["bjq"]["version"], "0.1.2")

    def test_mold_atomic_upgrade_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            opt_mold = home / ".local/opt/mold"
            (opt_mold / "bin").mkdir(parents=True)
            old_mold = b"#!/bin/sh\necho mold 3.0.0\n"
            (opt_mold / "bin/mold").write_bytes(old_mold)
            (opt_mold / "bin/mold").chmod(0o755)
            (opt_mold / "bin/ld.mold").write_bytes(old_mold)
            (opt_mold / "bin/ld.mold").chmod(0o755)

            new_mold = b"#!/bin/sh\necho mold 3.1.0\n"
            new_tar = _make_tar_gz_bytes(
                {
                    "mold-3.1.0-x86_64-linux/bin/mold": new_mold,
                    "mold-3.1.0-x86_64-linux/bin/ld.mold": new_mold,
                }
            )
            new_sha = hashlib.sha256(new_tar).hexdigest()
            latest = {
                "version": "v3.1.0",
                "url": "https://example.com/mold-3.1.0-x86_64-linux.tar.gz",
                "sha256": new_sha,
                "asset_name": "mold-3.1.0-x86_64-linux.tar.gz",
                "release_notes": "",
            }
            state = {
                "schema_version": 1,
                "tools": {"mold": {"version": "v3.0.0", "sha256": "2" * 64, "flags": []}},
                "watched": {},
                "alerts": [],
                "notified_alert_ids": [],
            }
            with (
                mock.patch.object(updater, "HOME", home),
                mock.patch.object(updater, "STATE_DIR", home / ".local/state/ai-config"),
                mock.patch.object(updater, "STATE_FILE", home / ".local/state/ai-config/devtools-state.json"),
                mock.patch.object(updater, "ADAPT_MD", home / ".local/state/ai-config/devtools-adaptations.md"),
                mock.patch.object(updater, "fetch_latest", return_value=latest),
                mock.patch.object(updater, "_download_file", side_effect=lambda u, d, **k: d.write_bytes(new_tar)),
            ):
                res = updater.update_tool("mold", updater.TOOLS["mold"], state, {})
                self.assertEqual(res["status"], "upgraded")
                self.assertEqual((opt_mold / "bin/mold").read_bytes(), new_mold)
                self.assertEqual((home / ".local/opt/mold.prev/bin/mold").read_bytes(), old_mold)
                self.assertEqual((home / ".local/bin/mold").resolve(), (opt_mold / "bin/mold").resolve())
                self.assertEqual((home / ".local/bin/ld.mold").resolve(), (opt_mold / "bin/ld.mold").resolve())

                rb = updater.rollback_tool("mold", state)
                self.assertEqual(rb["status"], "rolled_back")
                self.assertEqual((opt_mold / "bin/mold").read_bytes(), old_mold)


class AdaptationRadarTests(unittest.TestCase):
    def test_no_flag_diff_alerts_on_initial_baseline(self) -> None:
        alerts = updater.detect_adaptations("blood-browser", None, "v0.1.6", ["--output", "--tls-ca"], "")
        self.assertEqual(alerts, [])
        alerts2 = updater.detect_adaptations("blood-browser", {"flags": []}, "v0.1.6", ["--output", "--tls-ca"], "")
        self.assertEqual(alerts2, [])

    def test_blood_browser_sensitive_and_removed_wrapper_flags(self) -> None:
        old_entry = {"flags": ["--output", "--print-to-pdf", "--html", "--quiet"]}
        new_flags = ["--output", "--html", "--user-data-dir", "--cookie-jar", "--verbose"]
        alerts = updater.detect_adaptations(
            "blood-browser",
            old_entry,
            "v0.2.0",
            new_flags,
            "Security audit notes: breaking sandbox change in 1.0.0",
        )
        by_kind = {a["kind"]: a for a in alerts}
        self.assertIn("new_sensitive_flags", by_kind)
        self.assertEqual(by_kind["new_sensitive_flags"]["severity"], "high")
        self.assertIn("--user-data-dir", by_kind["new_sensitive_flags"]["details"]["added"])
        self.assertIn("wrapper_flag_removed", by_kind)
        self.assertEqual(by_kind["wrapper_flag_removed"]["severity"], "high")
        self.assertIn("--print-to-pdf", by_kind["wrapper_flag_removed"]["details"]["removed"])
        self.assertIn("cli_flags_changed", by_kind)
        self.assertEqual(by_kind["cli_flags_changed"]["severity"], "info")
        self.assertIn("release_notes_keyword", by_kind)
        self.assertEqual(by_kind["release_notes_keyword"]["severity"], "high")

    def test_watched_repo_alerts_once_on_milestone_tag(self) -> None:
        state: dict = {"watched": {}, "alerts": []}
        gh = {"tag_name": "v0.1.0", "body": "First beta release", "html_url": "https://github.com/anomalyco/blood/releases/tag/v0.1.0"}
        with mock.patch.object(updater, "_http_json", return_value=gh):
            first = updater.check_watched_repos(state)
            second = updater.check_watched_repos(state)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["kind"], "watched_repo_milestone")
        self.assertEqual(second, [])


class PinSyncAndApplyUpgradeTests(unittest.TestCase):
    def test_patch_apply_config_pins_updates_and_inserts_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_apply = Path(td) / "apply-config.py"
            tmp_apply.write_bytes((SCRIPTS_DIR / "apply-config.py").read_bytes())

            updates = {
                "uq": {"url": "https://example.com/uq-0.4.0.tar.gz", "sha256": "a" * 64},
                "sccache": {"url": "https://example.com/sccache-0.23.0.tar.gz", "sha256": "b" * 64},
            }
            changed = updater.patch_apply_config_pins(tmp_apply, updates)
            self.assertTrue(changed)

            # Valid Python syntax and exact parsed pins
            text = tmp_apply.read_text(encoding="utf-8")
            compile(text, str(tmp_apply), "exec")
            pins = updater._read_apply_config_pins(tmp_apply)
            self.assertEqual(pins["uq"]["url"], "https://example.com/uq-0.4.0.tar.gz")
            self.assertEqual(pins["uq"]["sha256"], "a" * 64)
            self.assertEqual(pins["sccache"]["url"], "https://example.com/sccache-0.23.0.tar.gz")
            self.assertEqual(pins["sccache"]["sha256"], "b" * 64)

            # Idempotent second call
            self.assertFalse(updater.patch_apply_config_pins(tmp_apply, updates))

    def test_apply_config_upgrade_devtools_flag_upgrades_existing_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            live_uq = home / ".local/bin/uq"
            live_uq.parent.mkdir(parents=True, exist_ok=True)
            live_uq.write_bytes(b"OLD_UQ_BYTES")
            live_uq.chmod(0o755)

            new_tar = _make_tar_gz_bytes({"uq": b"NEW_UQ_BYTES"})
            new_sha = hashlib.sha256(new_tar).hexdigest()

            tr_no_upgrade = apply_config.Tracker(dry_run=False, no_backup=False)
            tr_upgrade = apply_config.Tracker(dry_run=False, no_backup=False)

            with (
                mock.patch.object(apply_config, "HOME", home),
                mock.patch.object(apply_config, "_fetch_release_sha256", return_value=new_sha),
                mock.patch("urllib.request.urlopen", return_value=FakeHTTPResponse(new_tar)),
            ):
                apply_config._install_release_tool("uq", "https://example.com/uq.tar.gz", "tar.gz", tr_no_upgrade, upgrade=False)
                self.assertEqual(tr_no_upgrade.unchanged, 1)
                self.assertEqual(live_uq.read_bytes(), b"OLD_UQ_BYTES")

                apply_config._install_release_tool("uq", "https://example.com/uq.tar.gz", "tar.gz", tr_upgrade, upgrade=True)
                self.assertEqual(tr_upgrade.updated, 1)
                self.assertEqual(live_uq.read_bytes(), b"NEW_UQ_BYTES")
                self.assertEqual((home / ".local/bin/uq.prev").read_bytes(), b"OLD_UQ_BYTES")

    def test_export_sync_scan_only_does_not_deadlock_under_sync_lock(self) -> None:
        import fcntl
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            lock_file = Path(td) / "ai-config-sync.lock"
            fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                fake_home = Path(td) / "home"
                fake_home.mkdir(parents=True, exist_ok=True)
                env = {**os.environ, "XDG_RUNTIME_DIR": td, "HOME": str(fake_home)}
                res = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / "export-sync.py"), "--scan-only", "--quiet"],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)


class MoldRollbackRegressionTests(unittest.TestCase):
    def test_mold_rollback_swaps_dir_and_symlinks_and_keeps_prev_idempotent(self):
        """rollback_tool for mold swaps dir and bin/mold + bin/ld.mold symlinks atomically
        and keeps mold.prev symmetric for idempotent rollback."""
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            opt_mold = home / ".local/opt/mold"
            (opt_mold / "bin").mkdir(parents=True)
            (opt_mold / "bin/mold").write_bytes(b"MOLD_CURRENT\n")
            (opt_mold / "bin/mold").chmod(0o755)
            (opt_mold / "bin/ld.mold").write_bytes(b"MOLD_CURRENT\n")
            (opt_mold / "bin/ld.mold").chmod(0o755)

            prev_dir = home / ".local/opt/mold.prev"
            (prev_dir / "bin").mkdir(parents=True)
            (prev_dir / "bin/mold").write_bytes(b"MOLD_BACKUP\n")
            (prev_dir / "bin/mold").chmod(0o755)
            (prev_dir / "bin/ld.mold").write_bytes(b"MOLD_BACKUP\n")
            (prev_dir / "bin/ld.mold").chmod(0o755)

            state = {
                "schema_version": 1,
                "tools": {"mold": {"version": "v3.1.0", "sha256": "a" * 64, "flags": []}},
                "watched": {},
                "alerts": [],
                "notified_alert_ids": [],
            }
            with (
                mock.patch.object(updater, "HOME", home),
                mock.patch.object(updater, "STATE_DIR", home / ".local/state/ai-config"),
                mock.patch.object(updater, "STATE_FILE", home / ".local/state/ai-config/devtools-state.json"),
                mock.patch.object(updater, "ADAPT_MD", home / ".local/state/ai-config/devtools-adaptations.md"),
            ):
                rb = updater.rollback_tool("mold", state)

            self.assertEqual(rb["status"], "rolled_back")
            # After rollback, opt_mold should contain the backup content
            self.assertEqual((opt_mold / "bin/mold").read_bytes(), b"MOLD_BACKUP\n")
            self.assertEqual((opt_mold / "bin/ld.mold").read_bytes(), b"MOLD_BACKUP\n")
            # bin/mold and bin/ld.mold symlinks should point to opt_mold
            bin_mold = home / ".local/bin/mold"
            bin_ld_mold = home / ".local/bin/ld.mold"
            self.assertTrue(bin_mold.is_symlink())
            self.assertTrue(bin_ld_mold.is_symlink())
            self.assertEqual(bin_mold.resolve(), (opt_mold / "bin/mold").resolve())
            self.assertEqual(bin_ld_mold.resolve(), (opt_mold / "bin/ld.mold").resolve())
            # mold.prev should exist and contain the original current content (symmetric swap)
            self.assertTrue(prev_dir.is_dir())
            self.assertEqual((prev_dir / "bin/mold").read_bytes(), b"MOLD_CURRENT\n")

    def test_mold_rollback_post_swap_failure_restores_active_without_data_loss(self):
        """Post-swap failure must move opt_mold back to prev before restoring curr_tmp."""
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            opt_mold = home / ".local/opt/mold"
            (opt_mold / "bin").mkdir(parents=True)
            for name in ("mold", "ld.mold"):
                p = opt_mold / "bin" / name
                p.write_bytes(b"MOLD_CURRENT\n")
                p.chmod(0o755)
            prev_dir = home / ".local/opt/mold.prev"
            (prev_dir / "bin").mkdir(parents=True)
            for name in ("mold", "ld.mold"):
                p = prev_dir / "bin" / name
                p.write_bytes(b"MOLD_BACKUP\n")
                p.chmod(0o755)
            state = {"schema_version": 1, "tools": {"mold": {"version": "v3.1.0", "sha256": "a" * 64, "flags": []}}, "watched": {}, "alerts": [], "notified_alert_ids": []}
            real_replace = updater.os.replace

            def fail_symlink_swap(src, dst):
                if Path(dst) == home / ".local/bin/mold":
                    raise OSError("simulated symlink swap failure")
                return real_replace(src, dst)

            with (
                mock.patch.object(updater, "HOME", home),
                mock.patch.object(updater, "STATE_DIR", home / ".local/state/ai-config"),
                mock.patch.object(updater, "STATE_FILE", home / ".local/state/ai-config/devtools-state.json"),
                mock.patch.object(updater, "ADAPT_MD", home / ".local/state/ai-config/devtools-adaptations.md"),
                mock.patch.object(updater.os, "replace", side_effect=fail_symlink_swap),
            ):
                with self.assertRaisesRegex(OSError, "simulated symlink swap failure"):
                    updater.rollback_tool("mold", state)
            self.assertEqual((opt_mold / "bin/mold").read_bytes(), b"MOLD_CURRENT\n")
            self.assertEqual((opt_mold / "bin/ld.mold").read_bytes(), b"MOLD_CURRENT\n")
            self.assertEqual((prev_dir / "bin/mold").read_bytes(), b"MOLD_BACKUP\n")
            self.assertEqual((prev_dir / "bin/ld.mold").read_bytes(), b"MOLD_BACKUP\n")

    def test_mold_rollback_raises_when_backup_incomplete(self):
        """rollback_tool for mold raises FileNotFoundError and leaves existing opt/mold and
        bin/mold untouched when backup is incomplete (missing bin/mold or bin/ld.mold)."""
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            # Create incomplete backup: prev dir exists but missing bin/mold
            prev_dir = home / ".local/opt/mold.prev"
            (prev_dir / "bin").mkdir(parents=True)
            (prev_dir / "bin/ld.mold").write_bytes(b"ONLY_LD\n")

            opt_mold = home / ".local/opt/mold"
            (opt_mold / "bin").mkdir(parents=True)
            (opt_mold / "bin/mold").write_bytes(b"CURRENT_MOLD\n")
            (opt_mold / "bin/mold").chmod(0o755)
            (opt_mold / "bin/ld.mold").write_bytes(b"CURRENT_LD\n")
            (opt_mold / "bin/ld.mold").chmod(0o755)

            state = {
                "schema_version": 1,
                "tools": {"mold": {"version": "v3.1.0", "sha256": "a" * 64, "flags": []}},
                "watched": {},
                "alerts": [],
                "notified_alert_ids": [],
            }
            with (
                mock.patch.object(updater, "HOME", home),
                mock.patch.object(updater, "STATE_DIR", home / ".local/state/ai-config"),
                mock.patch.object(updater, "STATE_FILE", home / ".local/state/ai-config/devtools-state.json"),
                mock.patch.object(updater, "ADAPT_MD", home / ".local/state/ai-config/devtools-adaptations.md"),
            ):
                with self.assertRaises(FileNotFoundError):
                    updater.rollback_tool("mold", state)

            # opt/mold should be untouched
            self.assertTrue((opt_mold / "bin/mold").exists())
            self.assertEqual((opt_mold / "bin/mold").read_bytes(), b"CURRENT_MOLD\n")
            self.assertEqual((opt_mold / "bin/ld.mold").read_bytes(), b"CURRENT_LD\n")
            # prev should also be untouched
            self.assertTrue((prev_dir / "bin/ld.mold").exists())


if __name__ == "__main__":
    unittest.main()
