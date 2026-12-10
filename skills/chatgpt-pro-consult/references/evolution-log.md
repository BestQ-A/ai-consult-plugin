# `chatgpt-pro-consult` Evolution Log

## `v0.1.0` — 2026-12-10 (Public Multi-Harness Plugin Release)

- Extracted and generalized the battle-tested `ChatGPT.exe` CDP `9224` automation CLI into a clean, workspace-agnostic skill inside `ai-consult-plugin` (compatible with Antigravity, Claude Code, Codex, OMP, and Cursor).
- Removed all project-specific CLI defaults (`--gizmo-id`, `--title`, `--project`, `--project-folder`, `bootstrap_label`) so every subcommand works generically across any project or thread.
- Retained all hardened transport and selector fixes:
  - WMI-detached primary-profile launch (`--use-primary-profile --restart-if-no-cdp`) with active `codex exec` protection.
  - Dynamic `/json/list` target filtering (skipping `avatar-overlay` and `detached-window`) plus dual `auth_webview` / MXC `Request.safeGet` transport.
  - Visible-bounds DOM filtering (`width > 0 && height > 0`) for dual-surface panels and hidden `hover-card` dialogs.
  - `server_turn_complete` guard (`recipient == "all"` and `end_turn != false`) for multi-wave `Pro` reasoning.
  - Lossless Copy + `backend-api` cross-check, safe `.zip` unpack, and `VERBATIM_PREFIX_SHA256` readback verification.
  - Space persistent sync (`space-sync`) with fail-closed root folder guard and ASCII progress bars.
