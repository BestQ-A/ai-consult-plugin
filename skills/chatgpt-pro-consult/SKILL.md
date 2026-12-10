---
name: chatgpt-pro-consult
description: Consults Cloud ChatGPT Pro via the local ChatGPT desktop app (ChatGPT.exe CDP 127.0.0.1:9224), supporting Space persistent context, <20 MB delta bundles, non-blocking polling, lossless Markdown + sandbox deliverable .zip harvest with SHA-256 verification, and hard auth/CAPTCHA stop guards. Use when asked to consult ChatGPT Pro, run authoritative second-opinion engineering audits, or pair ChatGPT Pro with gemini-web-consult for dual-model cross-checks.
---

# Cloud ChatGPT Pro Consult (`ChatGPT.exe` CDP `9224`)

Full architecture notes: [architecture-and-sop.md](./references/architecture-and-sop.md). Change history: [evolution-log.md](./references/evolution-log.md).

## 1. When to Use / Not Use

- **Use** for final engineering sign-off, safety/math/numerical cross-checks, architecture arbitration, and adversarial second-opinion reviews via Cloud `ChatGPT · Pro` after local deterministic checks pass.
- **Do not use** for routine edits, fast unit-test loops, or huge binary (>200 MB) asset checks. Run fast local deterministic checks (`unittest`, `pytest`, `node --check`, linters) first and pre-disclose any pruned large assets in a manifest.
- **Do not drive UI via headless OS GUI injection**: Always use the CDP `9224` CLI below.

## 2. Hard Safety & Auth Rules

1. **Launch detached with primary profile (Windows MSIX `OpenAI.Codex_26.1111+`)**:
   - Preferred CLI (`Win32_Process.Create` WMI-detached + `%APPDATA%\Codex\web\Codex` primary profile):
     `python <skill-dir>/scripts/chatgpt_pro_cdp.py launch --use-primary-profile --restart-if-no-cdp`
   - MSIX alias form (pass `--user-data-dir` so `26.1111+` does not split into a separate `web\chatgpt-desktop` profile):
     `chatgpt-desktop.exe --remote-debugging-port=9224 --remote-allow-origins=* --user-data-dir="%APPDATA%\Codex\web\Codex"`
2. **NEVER read, copy, or tamper with `Cookies`, `Local Storage`, `auth.json`, or browser/MSIX profile storage.** Rely strictly on the running signed-in container session.
3. **NEVER bypass login walls, Turnstile, or CAPTCHA.** `chatgpt_pro_cdp.py` checks visible alerts, auth prompts, and Turnstile/CAPTCHA nodes; if gated, **stop immediately and report the block to the user**.
4. **NEVER click Stop** during `status`, `poll`, or while `hasStop=true` (~15–30 min deep reasoning is normal for Cloud `Pro`).

## 3. Three-Layer Context Architecture

1. **Layer 1 — Cloud Persistent Truth (`Space` + `Project` instructions/sources)**:
   - Store static reference manuals, schemas, and standing acceptance gates in `https://chatgpt.com/space` and your linked Cloud `Project` once via `space-sync`, keeping per-round `.zip` bundles thin.
   - Cloud `ChatGPT` threads inherit `Space` & `Project` sources; local `Codex` threads do not.
2. **Layer 2 — Local Deterministic Gate (non-LLM)**:
   - Run full local tests, syntax checks, and large-asset verifiers before uploading; record omitted large-asset hashes in a manifest.
3. **Layer 3 — `< 20 MB` Delta Bundle + CDP `9224` Closed Loop**:
   - Package changed source, tests, specs, and dossier into one `< 20 MB` (target `< 15 MB`) `.zip` with exact byte size and SHA-256 pinned in the prompt header.

## 4. Standard CLI Workflow

Entrypoint (Python 3.10+ stdlib only, JSON stdout, ASCII progress bars on `stderr`, optional `--progress-file <json>` / `--quiet`, supports `--dry-run`):

```bat
python <skill-dir>/scripts/chatgpt_pro_cdp.py <subcommand> [options]
```

*(Resolve `<skill-dir>` to the directory containing this `SKILL.md` file.)*

1. **Inspect / Launch / Navigate**:
   - `... status` — returns `/json/version`, resolved targets, `title`, `mode` (`ChatGPT`), `model` (`Pro` / `6 Pro`), `hasStop`, and alert/auth/CAPTCHA flags.
   - `... launch [--wait-sec 20] [--use-primary-profile] [--restart-if-no-cdp]` — spawns `ChatGPT.exe` detached with CDP enabled; refuses to restart if active `codex exec` tasks are running.
   - `... list-conversations [--gizmo-id g-p-... --limit 28]` — lists global and optional Project conversations via the API target plus DOM sidebar `/c/<uuid>` links.
   - `... open-thread --title "<thread title>" [--project "<project folder>"]` — switches back to `ChatGPT` sidebar/thread by title. Note: on newer `ChatGPT.exe` builds with a 5-stop intensity slider (`aria-valuenow="0..4"`), verify `status` confirms the top `Pro` stop (`4`) before submitting.
2. **Submit** (validates `mode == "ChatGPT"`, `Pro` model, `hasStop == false`, zero alerts/CAPTCHA, optional `--expect-title`):
   - `... submit --expect-title "<title>" --file bundle.zip --prompt-file prompt.md`
   - Attaches `--file` via `DOM.setFileInputFiles`, waits for upload spinner clear + remove buttons, inserts prompt into `.ProseMirror`, clicks Send, and verifies post-send state.
3. **Non-blocking Poll** (read-only; never clicks Stop):
   - `... poll --conv-id <uuid> [--after-msg-id <prev_id>]`
   - Queries `/backend-api/conversation/<conv_id>` (via auth webview or MXC helper); reports `hasStop`, `server_turn_complete`, `head_state`, and latest assistant message `{id, create_time, char_len, is_new}`. Use timer/backoff (`~5–10 min` cadence for Pro) rather than tight polling.
4. **Lossless Harvest**:
   - `... harvest --conv-id <uuid> --after-msg-id <prev_id> --out-dir <dir> --out-md <reply.md>` — captures the latest verbatim reply, downloads `sandbox:/...` deliverables, and writes the `Provenance & Verbatim Integrity Ledger` with SHA-256 readback check.
   - `... harvest-thread --conv-id <uuid> [--after-msg-id <prev_id>] --out-dir <dir> --out-md <thread.md> [--skip-download]` — reconstructs full chronological turns, dumps `code_cells/`, and downloads/unpacks all deliverables per turn.
5. **Space Persistent Sync** (`Space → Your items → <project> → <subfolder>`):
   - `... space-sync --project-folder "<folder>" --subfolder "<sub?>" --dir <dir> [--file <f>] [--manifest-json <m.json>]`
   - Deduplicates existing filenames and uploads missing files in chunked batches. Switch `main_target` back to the target thread (`open-thread` / `status`) before running `harvest`.

## 5. Continuous Evolution Loop

After any `ChatGPT.exe` UI/DOM shift:
1. Update selectors/guards in `scripts/chatgpt_pro_cdp.py` and add offline regression tests.
2. Append a dated entry to `references/evolution-log.md`.
