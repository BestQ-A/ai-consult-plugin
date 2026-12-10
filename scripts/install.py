#!/usr/bin/env python3
"""Cross-harness installer and doctor for ai-consult-plugin.

Syncs the plugin / skills cleanly into Antigravity (AGY), Claude Code, Codex,
OMP (oh-my-pi), Cursor, and ~/.agents/skills using real directories so hosts
that skip Windows Directory Junctions (such as Antigravity) discover them
reliably.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_NAME = "ai-consult"
SKILLS = ("chatgpt-pro-consult", "gemini-web-consult")

IGNORE_PATTERNS = shutil.ignore_patterns("__pycache__", "*.pyc", ".git", ".pytest_cache", "*.tmp")


def _home() -> Path:
    return Path.home()


def _copy_dir_clean(src: Path, dst: Path, *, dry_run: bool) -> dict[str, Any]:
    if dry_run:
        return {"action": "copy", "src": str(src), "dst": str(dst), "dryRun": True}
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink() or (dst.exists() and dst.is_file()):
        dst.unlink()
    elif dst.exists():
        # Handle Windows junction safely before rmtree
        try:
            st = os.lstat(dst)
            is_reparse = bool(getattr(st, "st_file_attributes", 0) & 0x0400)
        except OSError:
            is_reparse = False
        if is_reparse:
            os.rmdir(dst)
        else:
            shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=IGNORE_PATTERNS)
    return {"action": "copied", "src": str(src), "dst": str(dst)}


def _sync_skills_to(skills_root: Path, *, dry_run: bool) -> list[dict[str, Any]]:
    results = []
    for name in SKILLS:
        src = REPO_ROOT / "skills" / name
        dst = skills_root / name
        results.append(_copy_dir_clean(src, dst, dry_run=dry_run))
    return results


def install_target(target: str, *, dry_run: bool = False) -> dict[str, Any]:
    home = _home()
    if target == "agy":
        plugin_dst = home / ".gemini" / "config" / "plugins" / PLUGIN_NAME
        res = _copy_dir_clean(REPO_ROOT, plugin_dst, dry_run=dry_run)
        return {"target": "agy", "mode": "plugin", "result": res}
    if target == "claude":
        return {"target": "claude", "mode": "skills", "results": _sync_skills_to(home / ".claude" / "skills", dry_run=dry_run)}
    if target == "codex":
        return {"target": "codex", "mode": "skills", "results": _sync_skills_to(home / ".codex" / "skills", dry_run=dry_run)}
    if target == "omp":
        return {"target": "omp", "mode": "skills", "results": _sync_skills_to(home / ".omp" / "agent" / "skills", dry_run=dry_run)}
    if target == "cursor":
        return {"target": "cursor", "mode": "skills", "results": _sync_skills_to(home / ".cursor" / "skills", dry_run=dry_run)}
    if target == "agents":
        return {"target": "agents", "mode": "skills", "results": _sync_skills_to(home / ".agents" / "skills", dry_run=dry_run)}
    raise ValueError(f"Unsupported target: {target}")


def run_doctor() -> dict[str, Any]:
    home = _home()
    checks: dict[str, Any] = {}
    agy_plugin = home / ".gemini" / "config" / "plugins" / PLUGIN_NAME
    checks["agy_plugin"] = {
        "path": str(agy_plugin),
        "pluginJson": (agy_plugin / "plugin.json").is_file(),
        "skills": {s: (agy_plugin / "skills" / s / "SKILL.md").is_file() for s in SKILLS},
    }
    for key, root in (
        ("claude_skills", home / ".claude" / "skills"),
        ("codex_skills", home / ".codex" / "skills"),
        ("omp_skills", home / ".omp" / "agent" / "skills"),
        ("cursor_skills", home / ".cursor" / "skills"),
        ("agents_skills", home / ".agents" / "skills"),
    ):
        checks[key] = {
            "root": str(root),
            "skills": {s: (root / s / "SKILL.md").is_file() for s in SKILLS},
        }
    return {"ok": True, "repoRoot": str(REPO_ROOT), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Install or verify ai-consult-plugin across agent harnesses")
    p.add_argument("--targets", nargs="+", choices=("agy", "claude", "codex", "omp", "cursor", "agents"))
    p.add_argument("--all", action="store_true", help="Install to all supported local harness skill/plugin roots")
    p.add_argument("--doctor", action="store_true", help="Inspect installation status across all harnesses")
    p.add_argument("--dry-run", action="store_true", help="Preview actions without modifying disk")
    args = p.parse_args(argv)

    if args.doctor and not (args.all or args.targets):
        print(json.dumps(run_doctor(), ensure_ascii=False, indent=2))
        return 0

    targets = ["agy", "claude", "codex", "omp", "cursor", "agents"] if args.all else (args.targets or [])
    if not targets:
        p.error("Specify --all, --targets ..., or --doctor")

    out = [install_target(t, dry_run=args.dry_run) for t in targets]
    payload: dict[str, Any] = {"ok": True, "installed": out}
    if args.doctor:
        payload["doctor"] = run_doctor()
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
