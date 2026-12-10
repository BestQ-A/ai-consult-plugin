# Gemini Web Consult Architecture & SOP

## 1. Why `ego-browser` + `gemini.google.com` Instead of `Gemini.exe` CDP

Verification on the official Windows `Gemini.exe` (`v1.26.0`, Electron `45.6.1`) confirmed two deliberate production hardening controls:

1. Electron Fuses lock `RunAsNode=0`, `EnableNodeOptionsEnvironmentVariable=0`, `EnableNodeCliInspectArguments=0`, `EnableCookieEncryption=1`, `EnableEmbeddedAsarIntegrityValidation=1`, and `OnlyLoadAppFromAsar=1`.
2. Main-process startup explicitly rejects Chromium debugging flags (`gemini.log`):
   `[ERROR] [security] Gemini: refusing to start — a debugging, network-override, or local script/asset injection switch is present on the command line. (switch: --remote-debugging-port)`

Therefore, `Gemini.exe` must never be launched with debugging flags or tampered with. Operating your already-signed-in `https://gemini.google.com` session inside **`ego-browser` (Ego Lite)** uses the exact same Google subscription, models (`Auto`, `4 Hydrogen`, `4 Neon`, `4 Carbon`), Thinking levels (`Low`, `Medium`, `High`), Tools (`Deep research`, `Canvas`, `Search Google`), Notebooks, and conversation history through a sanctioned browser path.

## 2. `ego-browser` Transport & Windows Pitfalls

- **Closed UTF-8 `stdin` invocation**: On Windows PowerShell / piped agent terminals, `ego-browser nodejs -e "..."` can hang waiting on an unclosed stdin pipe or mangle non-ASCII quotes. `gemini_web_consult.py` invokes `subprocess.run(["ego-browser", "nodejs"], input=script_utf8, encoding="utf-8")`, streaming UTF-8 cleanly and closing stdin immediately.
- **Sentinel framing across `stdout`/`stderr`**: `ego-browser nodejs` emits `console.log(...)` on `stderr`. Scripts frame structured JSON between `__GEMINI_WEB_JSON_BEGIN__` and `__GEMINI_WEB_JSON_END__`, surfacing `[ego-browser:notice]` lines cleanly without breaking parsing.
- **Single persistent TaskSpace**: Reuses `taskSpace("gemini-web-consult")` and page `p1` across invocations.

## 3. Verified Gemini Web DOM Contracts

| Surface | Selector / Mechanism | Notes |
| :--- | :--- | :--- |
| Model picker button | `button[data-test-id="bard-mode-menu-button"]` | Waits for visibility after `goto` / temporary-chat remount; skips clicking when target model is already active |
| Model radio options | `gem-menu-item[role="menuitemradio"]` | `Auto`, `4 Hydrogen`, `4 Neon`, `4 Carbon` |
| Thinking level submenu | `gem-menu-item` matching `/thinking level\|思考/i` | Child `.cdk-overlay-pane`: `Low`, `Medium`, `High` |
| Upload & tools menu | `button[aria-label="Upload & tools"]` | `Search Google`, `Create image`, `Create video`, `More tools` → `Canvas`, `Deep research`, `Guided learning` |
| Hidden file inputs | `input[type="file"][accept*=".txt"] >> nth=0` / `accept*="image/*"` | Waits for `button[aria-label^="close "]` inside `input-area-v2` |
| Prompt composer | `div.ql-editor[role="textbox"][contenteditable="true"]` | Insert via `page.keyboard.insertText(prompt)` |
| Send / Stop buttons | `button[aria-label="Send message"]` / `button[aria-label="Stop response"]` | Never click Stop during `status`, `poll`, or `harvest` |
| Temporary chat toggle | `temp-chat-button button` | `Turn on temporary chat` ↔ `Turn off temporary chat` |
| Completion barrier | `responseCount > prev && !hasStop && lastHasCopy && lastResponseLen > 0` | `Stop response` disappears ~1 s before `copy-button button` mounts |
| Lossless Markdown harvest | `model-response` → `copy-button button` + in-page `navigator.clipboard.write` / `writeText` spy | Captures raw Markdown verbatim without modifying OS clipboard; falls back to `message-content.innerText` only if empty |

## 4. Dual-Model Cross-Audit Pattern (`chatgpt-pro-consult` + `gemini-web-consult`)

Because `chatgpt-pro-consult` drives `ChatGPT.exe` on CDP `9224` and `gemini-web-consult` drives `https://gemini.google.com` in `ego-browser`, both run concurrently in a single agent session with zero port or UI collision:
1. Run local deterministic checks first.
2. Submit the same review packet to ChatGPT Pro and Gemini `4 Carbon (High)` in parallel.
3. Poll both non-blockingly and harvest verbatim Markdown + SHA-256 ledgers from each.
4. Reconcile discrepancies locally with direct evidence.
