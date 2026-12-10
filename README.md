# ai-consult-plugin

Multi-harness agent plugin for consulting flagship subscription models from **Antigravity (AGY)**, **Claude Code**, **Codex**, **OMP (oh-my-pi)**, and **Cursor** — without API-key billing duplication or bypassing application security controls.

## Included Skills

| Skill | Target | Transport | Highlights |
| :--- | :--- | :--- | :--- |
| **`chatgpt-pro-consult`** | Cloud `ChatGPT · Pro` (`ChatGPT.exe`) | Local CDP `127.0.0.1:9224` | WMI-detached primary-profile launch, MXC + auth webview transport, `<20 MB` `.zip` attachments, `Space` sync, non-blocking polling, lossless Markdown + `sandbox:/` deliverable unpack + SHA-256 ledger |
| **`gemini-web-consult`** | Google Gemini Web (`gemini.google.com`) | `ego-browser` (Ego Lite) | `4 Carbon` / `4 Neon` / `4 Hydrogen` / `Auto`, Thinking `Low`/`Medium`/`High`, `Deep research` / `Canvas`, file upload, `--temporary` scratch chats, non-destructive clipboard spy Markdown harvest + SHA-256 ledger |

Both skills enforce hard safety rules: never read or copy cookies/credentials, never bypass login walls or CAPTCHAs (immediately stop / hand off to user), and never click Stop while a model is reasoning.

## Installation

### Claude Code
```bash
claude plugin marketplace add whofly2016/ai-consult-plugin
claude plugin install ai-consult@ai-consult-marketplace
```

### OMP (oh-my-pi)
```bash
omp plugin marketplace add whofly2016/ai-consult-plugin
omp plugin install ai-consult@ai-consult-marketplace
```

### Antigravity (AGY)
Clone directly as a real directory (avoid Windows Directory Junctions in `~/.gemini/config/skills/`):
```bash
git clone https://github.com/whofly2016/ai-consult-plugin.git ~/.gemini/config/plugins/ai-consult
```

### Codex / Cursor / Multi-Harness Local Sync
```bash
git clone https://github.com/whofly2016/ai-consult-plugin.git
python ai-consult-plugin/scripts/install.py --all
python ai-consult-plugin/scripts/install.py --doctor
```

## Prerequisites

- Python 3.10+ (stdlib only, zero third-party packages)
- For `chatgpt-pro-consult`: Windows `ChatGPT.exe` desktop client (signed in)
- For `gemini-web-consult`: [`ego-browser`](https://lite.ego.app/) installed and signed into `https://gemini.google.com`

## Tests

```bash
python -B -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

## License

MIT
