---
name: gemini-web-consult
description: Consults Google Gemini web (https://gemini.google.com — 4 Carbon / 4 Neon / 4 Hydrogen / Auto, Thinking levels Low/Medium/High, Deep research, Canvas, file uploads) from any coding agent session via ego-browser, with non-blocking polling, lossless Markdown + SHA-256 verbatim harvest, and hard auth/CAPTCHA stop guards. Use when asked to ask/consult Gemini web or desktop subscription models, run second-opinion reviews in Gemini, or pair Gemini with chatgpt-pro-consult for dual-model cross-checks.
---

# Gemini Web Consult (`ego-browser` + `gemini.google.com`)

Full architecture notes: [architecture-and-sop.md](./references/architecture-and-sop.md). Change history: [evolution-log.md](./references/evolution-log.md).

## 1. When to Use / Not Use

- **Use** when you want an agent session to consult your logged-in Google Gemini subscription (`4 Carbon`, `4 Neon`, `4 Hydrogen`, `Auto`, Thinking `Low`/`Medium`/`High`, `Deep research`, `Canvas`, or file-attached reviews) — especially for second-opinion architecture/design audits, creative/UX reviews, or dual-model cross-checks alongside `chatgpt-pro-consult`.
- **Why `ego-browser` instead of `Gemini.exe` CDP**: Official `Gemini.exe` (`v1.26.0+`) enforces a built-in `[security]` guard that refuses to start whenever `--remote-debugging-port` is present. `ego-browser` operates your logged-in `https://gemini.google.com` session cleanly through a sanctioned browser path.
- **Do not use** for fast local unit tests, routine edits, or huge binary files (>50 MB). Run local deterministic checks first.

## 2. Hard Safety & Auth Rules

1. **NEVER read, copy, or tamper with browser Cookies, Local Storage, or credential stores.** Rely strictly on the user's logged-in `ego-browser` session.
2. **NEVER bypass login walls, Google 2FA, Turnstile, or CAPTCHA.** `gemini_web_consult.py` checks for redirects to `accounts.google.com`, visible `Sign in`/`登录` buttons, and CAPTCHA nodes; if gated, it calls `task.handOff()`, outputs `status: "BLOCKED"`, and exits with code `2` — **stop immediately and ask the user to sign in or resolve the challenge in Ego Lite**.
3. **NEVER click `Stop response`** during `status`, `poll`, or `harvest` (`Deep research` or `4 Carbon` High thinking can legitimately run several minutes).
4. **NEVER pollute the user's OS clipboard**: `harvest` intercepts `navigator.clipboard.write` / `writeText` strictly inside the page during the Copy-button click and restores the original methods in `finally`.
5. **Single dedicated TaskSpace**: Always reuse the named TaskSpace `gemini-web-consult` (page `p1`). Never spawn duplicate TaskSpaces to recover from a slow or blocked page.

## 3. Standard CLI Workflow

Entrypoint (Python 3.10+ stdlib only, UTF-8 JSON stdout, invokes `ego-browser nodejs` over closed UTF-8 stdin to avoid Windows PowerShell quoting/pipe hangs, supports `--dry-run`):

```bat
python <skill-dir>/scripts/gemini_web_consult.py <subcommand> [options]
```

*(Resolve `<skill-dir>` to the directory containing this `SKILL.md` file.)*

1. **Inspect / Open**:
   - `... status [--open-if-needed] [--check-thinking]` — checks URL, conversation ID, title, active `model`, `temporaryChat`, `hasStop`, `userQueryCount`, `responseCount`, `turnComplete`, and auth/CAPTCHA flags.
   - `... list-conversations [--limit 30]` — lists visible recent chats (`/app/<id>`) and Notebooks (`/notebook/<id>`) from the sidebar.
   - `... new-chat [--temporary] [--model Carbon|Neon|Hydrogen|Auto] [--thinking Low|Medium|High]` — starts a fresh chat (use `--temporary` for scratch/disposable consultations so real chat history stays clean).
   - `... open-thread (--conv-id <id> | --url <url> | --title <substring>)` — opens an existing Gemini thread and waits for turns to mount.
2. **Submit** (validates logged-in, zero CAPTCHA, `hasStop == false`, optional `--expect-title`):
   - `... submit --prompt-file prompt.md [--file a.zip --file b.md] [--model Carbon] [--thinking High] [--tool "Deep research"] [--new-chat] [--temporary]`
   - Attaches local files via Gemini's hidden `<input type="file">`, waits for `button[aria-label^="close "]` confirmation, inserts the prompt into `.ql-editor[role="textbox"]`, clicks `Send message`, and verifies post-send activity.
3. **Non-blocking Poll** (read-only; never clicks Stop):
   - `... poll [--after-response-count <N>] [--wait-sec 0] [--interval-sec 4]`
   - Reports `hasStop`, `responseCount`, `isNew`, `hasCopy`, and **`turnComplete`** (`!hasStop && hasCopy && textLen > 0 && isNew`, handling the ~1 s gap between `Stop response` hiding and `copy-button` mounting).
   - For fast models (`Hydrogen` / `Low`), `--wait-sec 45` is fine; for deep reasoning (`Carbon High` / `Deep research`), call with `--wait-sec 0` on a timer/backoff rather than blocking.
4. **Lossless Harvest**:
   - `... harvest [--turn-index -1] [--out-md reply.md] [--out-json meta.json]` — captures verbatim Markdown via the non-destructive Copy spy, writes the `Provenance & Verbatim Integrity Ledger` (`VERBATIM_PREFIX_BYTES` + `VERBATIM_PREFIX_SHA256`), and verifies SHA-256 readback.
   - `... harvest-thread [--out-md thread.md] [--out-json thread.json]` — harvests all turns in chronological order with a single SHA-256 ledger.
5. **Cleanup**:
   - `... finish [--keep-page]` — closes the dedicated TaskSpace cleanly when completely done.

## 4. Continuous Evolution Loop

After any Gemini Web DOM shift:
1. Update selectors/guards in `scripts/gemini_web_consult.py` and add offline regression tests in `tests/test_gemini_web_consult.py`.
2. Append a dated entry to `references/evolution-log.md`.
