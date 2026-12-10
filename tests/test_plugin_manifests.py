"""Manifest integrity, skill frontmatter, and public-repo PII sanitization tests."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MANIFEST_PATHS = [
    REPO_ROOT / "plugin.json",
    REPO_ROOT / ".claude-plugin" / "plugin.json",
    REPO_ROOT / ".claude-plugin" / "marketplace.json",
    REPO_ROOT / ".codex-plugin" / "plugin.json",
    REPO_ROOT / ".cursor-plugin" / "plugin.json",
    REPO_ROOT / ".agents" / "plugins" / "marketplace.json",
]

FORBIDDEN_PATTERNS = [
    re.compile(r"work_ar_line", re.I),
    re.compile(r"AR产线自动化"),
    re.compile(r"评审光学测量台"),
    re.compile(r"g-p-6aab3da407f88191841dc56a25c63193", re.I),
    re.compile(r"C:\\Users\\61643|C:/Users/61643", re.I),
    re.compile(r"skylarisgodofworld@gmail\.com", re.I),
    re.compile(r"7750f2f19bb04733", re.I),
    re.compile(r"oc_6b288482268dc7cc3b6c69089c589fc5", re.I),
    re.compile(r"GFT-0000|AR-BOND-01"),
]


class TestPluginManifestsAndSanitization(unittest.TestCase):
    def test_all_manifests_parse_and_share_consistent_metadata(self) -> None:
        versions: set[str] = set()
        for path in MANIFEST_PATHS:
            self.assertTrue(path.is_file(), f"Missing manifest: {path}")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)
            if "version" in data:
                versions.add(str(data["version"]))
            if path.name == "marketplace.json":
                plugins = data.get("plugins") or []
                self.assertEqual(len(plugins), 1)
                self.assertEqual(plugins[0]["name"], "ai-consult")
            else:
                self.assertEqual(data["name"], "ai-consult")
        self.assertEqual(len(versions), 1, f"Version mismatch across manifests: {versions}")

    def test_skill_frontmatter_and_bundled_scripts_exist(self) -> None:
        expected = {
            "chatgpt-pro-consult": "scripts/chatgpt_pro_cdp.py",
            "gemini-web-consult": "scripts/gemini_web_consult.py",
        }
        for skill_name, rel_script in expected.items():
            skill_dir = REPO_ROOT / "skills" / skill_name
            skill_md = skill_dir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing {skill_md}")
            self.assertTrue((skill_dir / rel_script).is_file(), f"Missing {skill_dir / rel_script}")
            text = skill_md.read_text(encoding="utf-8")
            m = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
            self.assertIsNotNone(m, f"Missing YAML frontmatter in {skill_md}")
            fm = m.group(1)
            self.assertRegex(fm, rf"(?m)^name:\s*{re.escape(skill_name)}\s*$")
            self.assertRegex(fm, r"(?m)^description:\s*.+$")
            self.assertIn(rel_script, text)

    def test_no_private_project_or_personal_pii_leaks(self) -> None:
        this_file = Path(__file__).resolve()
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in (".git", "__pycache__") for part in path.parts):
                continue
            if path.resolve() == this_file:
                continue
            if path.suffix.lower() not in {".md", ".py", ".json", ".yml", ".yaml", ".txt"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in FORBIDDEN_PATTERNS:
                match = pat.search(text)
                self.assertIsNone(
                    match,
                    f"Forbidden private/PII token {pat.pattern!r} found in {path.relative_to(REPO_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
