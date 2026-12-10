# Cloud ChatGPT Pro Architecture & Space SOP

## 1. Dual Project Model & Storage Boundaries

`ChatGPT.exe` (Windows MSIX desktop app) hosts both **Cloud-Backed Linked Projects** and local workspace threads. Within a linked project, **Cloud Chat** (`Ask ChatGPT`) and **Local Work** (`Codex`) are physically isolated:

| Storage / Mount Domain | Visible To | Capacity / Scope | Best-Fit Artifacts |
| :--- | :--- | :--- | :--- |
| **1. `Space` (`https://chatgpt.com/space`)** | Cloud chats, collaborators, `@ChatGPT` pages | Persistent folders, Pages, files | Large reference PDFs/manuals, cross-round signoff reports, shared SOPs |
| **2. Cloud `Project` Sources / Instructions / Memory** | All Cloud chats in the linked project (ignored by local Codex threads) | Auto-inherited per project | Standing engineering rules, schema contracts, acceptance gates |
| **3. Local Repository** | Local agent / deterministic scripts (zero Cloud Pro disk access) | Full repo + `>200 MB` binary assets | Source, unit tests, CAD/media assets validated locally |
| **4. Single-Turn Attachments (`.zip`)** | Only that Cloud conversation turn | Keep `< 20 MB` (target `< 15 MB`) | Thin delta code + tests + specs + round dossier |

## 2. `ChatGPT.exe` MSIX Container & CDP `9224` Mechanics

- **Dual-Profile Split & WMI-Detached Launch (`26.1111+`)**:
  - Launching `chatgpt-desktop.exe` without `--user-data-dir` binds `%APPDATA%\Codex\web\chatgpt-desktop`, whereas Start Menu `ChatGPT.exe` binds `%APPDATA%\Codex\web\Codex`, causing dual-instance account splits (`404 conversation_inaccessible`).
  - `chatgpt_pro_cdp.py launch --use-primary-profile --restart-if-no-cdp` resolves `WindowsApps\OpenAI.Codex_*\app\ChatGPT.exe` with `--user-data-dir=%APPDATA%\Codex\web\Codex` and spawns detached via WMI `Win32_Process.Create` so parent process exits never kill `ChatGPT.exe`.
- **`/json/list` Target Filtering & MXC API Transport**:
  - Main SPA (`page`): `url == "app://-/index.html"` — connect here for DOM checks, `DOM.setFileInputFiles`, `Input.insertText`, Send, and Copy.
  - Overlays (`page`): `app://-/index.html?initialRoute=%2Favatar-overlay` and `app://-/detached-window.html?...` — always skip.
  - API transport (`auth_webview` or `mxc_main_target`): Legacy builds mount a `chatgpt.com/api/auth` `<webview>`; newer MXC builds (`prefer_mxc=true`) render Cloud threads natively in `app://-/index.html` and expose `Request.safeGet` / `Request.getResponse`. `select_api_target` handles both automatically.
- **Visible-Bounds Selector Guard**:
  - Dual-surface `ChatGPT.exe` keeps inactive panels mounted at `0×0` bounds ahead of visible panels in DOM order, and Space mounts hidden `hover-card` `[role="dialog"]` elements ahead of real modals. All selectors filter strictly on visible bounding rects (`width > 0 && height > 0`).
- **SubAgent Multi-Wave `server_turn_complete` Guard**:
  - While Cloud `Pro` executes multi-wave tool cells or when another tab is focused (`dom.hasStop == false`), intermediate assistant nodes have `end_turn: false` or `recipient != "all"`. `poll` checks both DOM `hasStop` and server-side `recipient == "all"` + `end_turn != false`.

## 3. Container Download & Integrity Mitigations

- **Sandbox Download Resolution**: Clicking `sandbox:/...` links inside `app://-/index.html` does not write files to disk. `harvest` resolves `/interpreter/download?message_id=...&sandbox_path=...` through the API target and unpacks `.zip` deliverables safely (preventing Zip Slip path traversal).
- **Single Deliverables `.zip` Convention**: Intermediate container paths can return `404` after turn completion. Instruct Cloud `Pro` to pack all generated logs, JSON reports, and artifacts into one standalone `[deliverables.zip](sandbox:/mnt/data/deliverables.zip)` link with surrounding whitespace so `metadata.content_references` is populated reliably.
- **Verbatim Integrity Ledger**: Never edit harvested output above the separator; `VERBATIM_PREFIX_BYTES` and `VERBATIM_PREFIX_SHA256` cryptographically lock the exact raw response prefix.
