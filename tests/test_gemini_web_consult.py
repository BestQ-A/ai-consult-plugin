"""Offline unit tests for skills/gemini-web-consult."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "skills" / "gemini-web-consult" / "scripts" / "gemini_web_consult.py"


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("gemini_web_consult", CLI_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestGeminiWebConsult(unittest.TestCase):
    def test_canonical_aliases_and_conv_id(self) -> None:
        mod = _load_cli_module()
        self.assertEqual(mod.canonical_model_name("carbon"), "Carbon")
        self.assertEqual(mod.canonical_model_name("4 Neon"), "Neon")
        self.assertEqual(mod.canonical_model_name("fast"), "Hydrogen")
        self.assertEqual(mod.canonical_thinking_level("high"), "High")
        self.assertEqual(mod.canonical_thinking_level("med"), "Medium")
        self.assertEqual(mod.canonical_tool_name("deep-research"), "Deep research")
        self.assertEqual(mod.extract_conv_id("https://gemini.google.com/app/abcdef1234567890"), "abcdef1234567890")
        self.assertEqual(mod.extract_conv_id("https://gemini.google.com/u/1/app/abcdef123456"), "abcdef123456")
        self.assertIsNone(mod.extract_conv_id("https://gemini.google.com/app"))

    def test_parse_ego_json_output_from_stderr_with_notices(self) -> None:
        mod = _load_cli_module()
        stderr = (
            "debug line\n"
            f"{mod.JSON_BEGIN}{{\"ok\":true,\"model\":\"Carbon\"}}{mod.JSON_END}\n"
            "[ego-browser:notice] Ego Lite update available\n"
        )
        payload, notices = mod.parse_ego_json_output("", stderr)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["model"], "Carbon")
        self.assertEqual(len(notices), 1)

    def test_blocked_auth_or_captcha_raises_blocked(self) -> None:
        mod = _load_cli_module()
        fake_cp = subprocess.CompletedProcess(
            args=["ego-browser", "nodejs"],
            returncode=0,
            stdout="",
            stderr=f"{mod.JSON_BEGIN}{{\"blocked\":true,\"blockReason\":\"CAPTCHA detected\"}}{mod.JSON_END}\n",
        )
        with mock.patch.object(subprocess, "run", return_value=fake_cp):
            with self.assertRaises(mod.GeminiWebError) as ctx:
                mod.run_ego_script("console.log('x')")
            self.assertEqual(ctx.exception.code, "BLOCKED")

    def test_verbatim_markdown_ledger_sha256_roundtrip(self) -> None:
        mod = _load_cli_module()
        body = "# Title\n\n- 中文测试 `x = 1`\n\n```python\nprint(42)\n```"
        with tempfile.TemporaryDirectory() as td:
            out_md = Path(td) / "reply.md"
            ledger = mod.write_verbatim_markdown_with_ledger(
                out_md,
                body,
                {
                    "url": "https://gemini.google.com/app/abcdef1234567890",
                    "convId": "abcdef1234567890",
                    "title": "Test Thread",
                    "model": "Carbon",
                    "turnIndex": 0,
                    "totalTurns": 1,
                    "captureMethod": "clipboard.write",
                },
            )
            self.assertTrue(ledger["prefixVerified"])
            raw = out_md.read_bytes()
            prefix_len = ledger["verbatimPrefixBytes"]
            self.assertEqual(raw[:prefix_len].decode("utf-8"), body)
            self.assertEqual(hashlib.sha256(raw[:prefix_len]).hexdigest(), ledger["verbatimPrefixSha256"])
            full_text = raw.decode("utf-8")
            self.assertIn("VERBATIM_PREFIX_SHA256", full_text)
            self.assertNotIn("---\n\n---", full_text)

    def test_cli_help_and_dry_run_subcommands(self) -> None:
        help_res = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", str(CLI_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for sub in ("status", "list-conversations", "new-chat", "open-thread", "submit", "poll", "harvest", "harvest-thread", "finish"):
            self.assertIn(sub, help_res.stdout)

        with tempfile.TemporaryDirectory() as td:
            pf = Path(td) / "prompt.md"
            af = Path(td) / "bundle.txt"
            pf.write_text("Review this design", encoding="utf-8")
            af.write_text("attachment body", encoding="utf-8")
            for argv in (
                ["--dry-run", "status", "--open-if-needed"],
                ["--dry-run", "new-chat", "--temporary", "--model", "carbon", "--thinking", "high"],
                ["--dry-run", "submit", "--prompt-file", str(pf), "--file", str(af), "--model", "carbon", "--tool", "deep-research"],
                ["--dry-run", "poll", "--after-response-count", "1", "--wait-sec", "10"],
                ["--dry-run", "harvest", "--out-md", str(Path(td) / "out.md")],
                ["--dry-run", "finish"],
            ):
                res = subprocess.run(
                    [sys.executable, "-B", "-X", "utf8", str(CLI_SCRIPT), *argv],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"Failed for {argv}: {res.stdout} {res.stderr}")
                self.assertTrue(json.loads(res.stdout)["dryRun"])

    def test_generated_scripts_contain_safety_and_completion_guards(self) -> None:
        mod = _load_cli_module()
        poll_js = mod.build_poll_script("gemini-web-consult", "p1", after_response_count=0, wait_sec=0, interval_sec=4)
        self.assertIn("assertCleanAuthGate", poll_js)
        self.assertIn("!st.hasStop && st.lastHasCopy && st.lastResponseLen > 0", poll_js)
        self.assertNotIn("stopBtn.click()", poll_js)

        submit_js = mod.build_submit_script(
            "gemini-web-consult",
            "p1",
            prompt="hello",
            files=[],
            model="Carbon",
            thinking="High",
            tools=[],
            new_chat=False,
            temporary=True,
            expect_title=None,
            upload_timeout_sec=30,
        )
        self.assertIn("refusing to interrupt", submit_js)
        self.assertIn("waitComposerReady", submit_js)
        self.assertIn("already active", submit_js)


if __name__ == "__main__":
    unittest.main()
