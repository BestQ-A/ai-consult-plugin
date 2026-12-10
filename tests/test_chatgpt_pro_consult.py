"""Offline unit tests for skills/chatgpt-pro-consult."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CDP_SCRIPT = REPO_ROOT / "skills" / "chatgpt-pro-consult" / "scripts" / "chatgpt_pro_cdp.py"


def _load_cdp_module():
    spec = importlib.util.spec_from_file_location("chatgpt_pro_cdp", CDP_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestChatGPTProConsult(unittest.TestCase):
    def test_cli_help_and_generic_defaults(self) -> None:
        help_res = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", str(CDP_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for sub in ("status", "launch", "list-conversations", "submit", "poll", "harvest", "harvest-thread", "open-thread", "space-sync"):
            self.assertIn(sub, help_res.stdout)

        mod = _load_cdp_module()
        parser = mod.build_parser()
        list_args = parser.parse_args(["list-conversations"])
        self.assertIsNone(list_args.gizmo_id)
        open_args = parser.parse_args(["open-thread", "--title", "My Design Review"])
        self.assertEqual(open_args.title, "My Design Review")
        self.assertIsNone(open_args.project)
        space_args = parser.parse_args(["space-sync", "--project-folder", "DemoProject"])
        self.assertEqual(space_args.project_folder, "DemoProject")

    def test_dry_run_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pf = Path(td) / "prompt.md"
            bf = Path(td) / "bundle.zip"
            pf.write_text("Audit this architecture.", encoding="utf-8")
            with zipfile.ZipFile(bf, "w") as zf:
                zf.writestr("hello.txt", "world")
            for argv in (
                ["status", "--dry-run"],
                ["launch", "--use-primary-profile", "--dry-run"],
                ["list-conversations", "--dry-run"],
                ["open-thread", "--title", "Demo", "--dry-run"],
                ["submit", "--prompt-file", str(pf), "--file", str(bf), "--dry-run"],
                ["poll", "--conv-id", "00000000-0000-0000-0000-000000000001", "--dry-run"],
                ["harvest", "--conv-id", "00000000-0000-0000-0000-000000000001", "--out-dir", td, "--out-md", str(Path(td) / "out.md"), "--dry-run"],
                ["space-sync", "--project-folder", "DemoProject", "--file", str(bf), "--dry-run"],
            ):
                res = subprocess.run(
                    [sys.executable, "-B", "-X", "utf8", str(CDP_SCRIPT), *argv],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"Failed for {argv}: {res.stdout} {res.stderr}")
                self.assertTrue(json.loads(res.stdout).get("dry_run"))

    def test_dynamic_target_filtering_skips_overlays(self) -> None:
        mod = _load_cdp_module()
        targets = [
            {"id": "ov", "type": "page", "url": "app://-/index.html?initialRoute=%2Favatar-overlay", "webSocketDebuggerUrl": "ws://127.0.0.1:9224/ov"},
            {"id": "det", "type": "page", "url": "app://-/detached-window.html?foo=1", "webSocketDebuggerUrl": "ws://127.0.0.1:9224/det"},
            {"id": "main", "type": "page", "url": "app://-/index.html", "webSocketDebuggerUrl": "ws://127.0.0.1:9224/main"},
            {"id": "auth", "type": "webview", "url": "https://chatgpt.com/api/auth/session", "webSocketDebuggerUrl": "ws://127.0.0.1:9224/auth"},
        ]
        self.assertEqual(mod.select_main_target(targets)["id"], "main")
        self.assertEqual(mod.select_auth_target(targets)["id"], "auth")

    def test_safe_zip_unpack_blocks_zip_slip_and_ledger_verifies_sha256(self) -> None:
        mod = _load_cdp_module()
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            evil_zip = tdp / "evil.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../escape.txt", "nope")
            with self.assertRaises(RuntimeError):
                mod.safe_unpack_zip(evil_zip, tdp / "out")

            raw_reply = "# Audit Verdict\n\nAll checks PASS.\n"
            raw_bytes = raw_reply.encode("utf-8")
            digest = hashlib.sha256(raw_bytes).hexdigest()
            ledger = mod.build_provenance_ledger(
                conv_id="00000000-0000-0000-0000-000000000001",
                msg_id="msg-1",
                harvest_method="ui_copy_and_backend",
                prefix_bytes=len(raw_bytes),
                prefix_sha256=digest,
                downloaded=[],
                out_dir=td,
                project_label="Demo",
                thread_label="Review",
            )
            self.assertIn(digest, ledger)


if __name__ == "__main__":
    unittest.main()
