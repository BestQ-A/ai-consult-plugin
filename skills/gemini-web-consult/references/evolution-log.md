# `gemini-web-consult` Evolution Log

## `v0.1.0` — 2026-12-10 (Initial Public Release)

- Implemented stdlib Python CLI wrapping `ego-browser nodejs` over closed UTF-8 stdin to consult `https://gemini.google.com` (`Auto`, `4 Hydrogen`, `4 Neon`, `4 Carbon`, Thinking levels `Low`/`Medium`/`High`, `Deep research`, `Canvas`, file uploads, temporary chat).
- Hardened against observed live runtime pitfalls:
  - Closed UTF-8 stdin invocation avoiding Windows pipe hangs and PowerShell quoting corruption.
  - Sentinel JSON framing scanning combined `stdout`/`stderr` (`ego-browser nodejs` writes `console.log` to `stderr`).
  - `waitComposerReady` + `waitForSelector(modeBtnSel)` after `goto` / temporary-chat toggle remount, plus no-op skip when requested model is already active.
  - `turnComplete` barrier requiring `!hasStop && lastHasCopy && lastResponseLen > 0 && isNew` to avoid harvesting in the ~1 s window before `copy-button` mounts.
  - Non-destructive in-page `navigator.clipboard.write` / `writeText` spy capturing lossless raw Markdown + `VERBATIM_PREFIX_SHA256` without polluting the OS clipboard.
  - Hard auth/CAPTCHA stop guard calling `task.handOff()` and exiting with code `2`.
