#!/usr/bin/env python3
"""ego-browser CLI for consulting Google Gemini web (https://gemini.google.com).

Pure Python 3.10+ stdlib wrapper around ``ego-browser nodejs`` (UTF-8 stdin)
supporting status, list-conversations, new-chat, open-thread, submit, poll,
harvest, harvest-thread, and finish with hard auth/CAPTCHA guards and
non-destructive verbatim Markdown capture + SHA-256 integrity ledgers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

JSON_BEGIN = "__GEMINI_WEB_JSON_BEGIN__"
JSON_END = "__GEMINI_WEB_JSON_END__"
DEFAULT_SPACE_NAME = "gemini-web-consult"
DEFAULT_PAGE_LABEL = "p1"
GEMINI_HOME_URL = "https://gemini.google.com/app"
LEDGER_SEPARATOR = "\n\n---\n\n## Provenance & Verbatim Integrity Ledger\n"

IMAGE_VIDEO_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico", ".heic",
    ".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v",
}

MODEL_ALIASES: dict[str, str] = {
    "auto": "Auto",
    "hydrogen": "Hydrogen",
    "4 hydrogen": "Hydrogen",
    "fast": "Hydrogen",
    "everyday": "Hydrogen",
    "neon": "Neon",
    "4 neon": "Neon",
    "deeper": "Neon",
    "carbon": "Carbon",
    "4 carbon": "Carbon",
    "pro": "Carbon",
    "code": "Carbon",
}

THINKING_ALIASES: dict[str, str] = {
    "low": "Low",
    "fast": "Low",
    "medium": "Medium",
    "med": "Medium",
    "balanced": "Medium",
    "high": "High",
    "deep": "High",
    "max": "High",
}

TOOL_ALIASES: dict[str, str] = {
    "search": "Search Google",
    "search google": "Search Google",
    "image": "Create image",
    "create image": "Create image",
    "video": "Create video",
    "create video": "Create video",
    "music": "Create music",
    "create music": "Create music",
    "canvas": "Canvas",
    "deep research": "Deep research",
    "deep-research": "Deep research",
    "research": "Deep research",
    "guided learning": "Guided learning",
    "guided-learning": "Guided learning",
}


class GeminiWebError(RuntimeError):
    """Structured error raised by gemini_web_consult operations."""

    def __init__(self, message: str, *, code: str = "GEMINI_WEB_ERROR", details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.details = details or {}


def canonical_model_name(name: str | None) -> str | None:
    if not name:
        return None
    key = name.strip().lower()
    return MODEL_ALIASES.get(key, name.strip())


def canonical_thinking_level(level: str | None) -> str | None:
    if not level:
        return None
    key = level.strip().lower()
    return THINKING_ALIASES.get(key, level.strip())


def canonical_tool_name(name: str) -> str:
    key = name.strip().lower()
    return TOOL_ALIASES.get(key, name.strip())


def extract_conv_id(url: str | None) -> str | None:
    if not url:
        return None
    m = re.search(r"gemini\.google\.com/(?:u/\d+/)?app/([A-Za-z0-9_-]{8,})", url)
    return m.group(1) if m else None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def normalize_win_path_for_ego(path: str | Path) -> str:
    return str(Path(path).resolve()).replace("\\", "/")


def parse_ego_json_output(stdout: str, stderr: str) -> tuple[dict[str, Any], list[str]]:
    combined = "\n".join(part for part in (stdout, stderr) if part)
    notices = [
        line.strip()
        for line in combined.splitlines()
        if "[ego-browser:notice]" in line
    ]
    start = combined.rfind(JSON_BEGIN)
    end = combined.rfind(JSON_END)
    if start == -1 or end == -1 or end < start:
        snippet = combined.strip()[-1200:]
        raise GeminiWebError(
            f"Missing JSON sentinel in ego-browser output: {snippet}",
            code="EGO_PARSE_ERROR",
            details={"outputTail": snippet},
        )
    raw = combined[start + len(JSON_BEGIN):end].strip()
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GeminiWebError(
            f"Failed to decode JSON payload from ego-browser: {exc}",
            code="EGO_JSON_DECODE_ERROR",
            details={"raw": raw[:800]},
        ) from exc
    if not isinstance(payload, dict):
        raise GeminiWebError("Expected JSON object payload from ego-browser", code="EGO_JSON_TYPE_ERROR")
    return payload, notices


def run_ego_script(script: str, *, timeout_sec: float = 90.0, ego_bin: str = "ego-browser") -> tuple[dict[str, Any], list[str]]:
    """Run an ESM script in ``ego-browser nodejs`` via closed UTF-8 stdin."""
    try:
        res = subprocess.run(
            [ego_bin, "nodejs"],
            input=script,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GeminiWebError(
            f"'{ego_bin}' CLI not found on PATH. Install/onboard Ego Lite first.",
            code="EGO_NOT_FOUND",
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise GeminiWebError(
            f"ego-browser script timed out after {timeout_sec}s",
            code="EGO_TIMEOUT",
        ) from exc

    if JSON_BEGIN in (res.stdout or "") or JSON_BEGIN in (res.stderr or ""):
        payload, notices = parse_ego_json_output(res.stdout or "", res.stderr or "")
        if payload.get("blocked"):
            raise GeminiWebError(
                payload.get("blockReason") or "Gemini web is gated by login or CAPTCHA",
                code="BLOCKED",
                details=payload,
            )
        if payload.get("error"):
            raise GeminiWebError(
                str(payload["error"]),
                code=str(payload.get("errorCode") or "EGO_SCRIPT_ERROR"),
                details=payload,
            )
        return payload, notices

    combined = "\n".join(p for p in (res.stdout, res.stderr) if p).strip()
    raise GeminiWebError(
        f"ego-browser exited with code {res.returncode}: {combined[-1200:]}",
        code="EGO_EXEC_FAILED",
        details={"returncode": res.returncode, "outputTail": combined[-1200:]},
    )


def _js_common_preamble(space_name: str, page_label: str) -> str:
    cfg = json.dumps({
        "spaceName": space_name,
        "pageLabel": page_label,
        "jsonBegin": JSON_BEGIN,
        "jsonEnd": JSON_END,
        "homeUrl": GEMINI_HOME_URL,
    }, ensure_ascii=False)
    return f"""
const CFG = {cfg};
const emit = (obj) => console.log(CFG.jsonBegin + JSON.stringify(obj) + CFG.jsonEnd);

async function openGeminiPage(openIfNeeded) {{
  const task = await taskSpace(CFG.spaceName);
  const pages = await task.pages();
  let page = pages.find((p) => p.label === CFG.pageLabel)
    ? task.page(CFG.pageLabel)
    : (pages.length > 0 ? task.page(pages[0].label) : await task.newPage());
  let url = await page.url();
  if (openIfNeeded && !/^https:\\/\\/gemini\\.google\\.com\\b/i.test(url || "")) {{
    await page.goto(CFG.homeUrl);
    await page.waitForTimeout(2500);
    url = await page.url();
  }}
  return {{ task, page }};
}}

async function readPageStatus(page) {{
  const url = await page.url();
  const title = await page.title();
  const dom = await page.evaluate(() => {{
    const vis = (el) => {{
      if (!el) return false;
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
    }};
    const href = location.href || "";
    const isAuthHost = /^https:\\/\\/accounts\\.google\\.com\\b/i.test(href);
    const hasLoginBtn = [...document.querySelectorAll("a, button")].some((el) => {{
      if (!vis(el)) return false;
      const t = (el.innerText || "").trim();
      return /^(sign in|log in|登录)$/i.test(t);
    }});
    const hasCaptcha = Boolean(
      document.querySelector(
        'iframe[src*="recaptcha"], iframe[src*="turnstile"], iframe[src*="hcaptcha"], #captcha, [id*="captcha"], [class*="captcha"]'
      )
    );
    const modeBtn = document.querySelector('button[data-test-id="bard-mode-menu-button"], bard-mode-switcher button');
    let model = null;
    if (modeBtn && vis(modeBtn)) {{
      model = (modeBtn.innerText || "").trim() || null;
      if (!model) {{
        const aria = modeBtn.getAttribute("aria-label") || "";
        const m = aria.match(/currently\\s+(.+)$/i);
        if (m) model = m[1].trim();
      }}
    }}
    const tempBtn = document.querySelector("temp-chat-button button");
    const tempAria = tempBtn ? (tempBtn.getAttribute("aria-label") || "") : "";
    const temporaryChat = /turn off temporary|关闭临时/i.test(tempAria);

    const stopBtn = [...document.querySelectorAll("button")].find((b) => {{
      if (!vis(b)) return false;
      const aria = (b.getAttribute("aria-label") || "").toLowerCase();
      return aria.includes("stop response") || aria === "stop" || aria.includes("停止回答") || aria.includes("停止生成");
    }});
    const hasStop = Boolean(stopBtn);

    const composer = [...document.querySelectorAll('div.ql-editor[role="textbox"][contenteditable="true"], rich-textarea [contenteditable="true"]')].find(vis);
    const userQueries = [...document.querySelectorAll("user-query")];
    const responses = [...document.querySelectorAll("model-response")];
    const lastResp = responses.at(-1) || null;
    const lastCopyBtn = lastResp
      ? lastResp.querySelector('copy-button button, button[aria-label="Copy"], button[aria-label*="复制"]')
      : null;
    const lastHasCopy = Boolean(lastCopyBtn && vis(lastCopyBtn));
    const lastText = lastResp
      ? (lastResp.querySelector("message-content, .markdown, .model-response-text")?.innerText || "").trim()
      : "";

    const alerts = [...document.querySelectorAll('[role="alert"], .mat-mdc-snack-bar-label')]
      .filter(vis)
      .map((el) => (el.innerText || "").trim())
      .filter(Boolean)
      .slice(0, 5);

    const convMatch = href.match(/gemini\\.google\\.com\\/(?:u\\/\\d+\\/)?app\\/([A-Za-z0-9_-]{{8,}})/);
    return {{
      href,
      convId: convMatch ? convMatch[1] : null,
      loggedOut: isAuthHost || hasLoginBtn,
      isAuthHost,
      hasLoginBtn,
      hasCaptcha,
      hasComposer: Boolean(composer),
      model,
      temporaryChat,
      hasStop,
      stopAria: stopBtn ? stopBtn.getAttribute("aria-label") : null,
      userQueryCount: userQueries.length,
      responseCount: responses.length,
      lastHasCopy,
      lastResponseLen: lastText.length,
      lastResponsePreview: lastText.slice(0, 200),
      turnComplete: responses.length > 0 && !hasStop && lastHasCopy && lastText.length > 0,
      alerts,
    }};
  }});
  return {{
    pageLabel: page.label,
    url,
    title,
    ...dom,
  }};
}}

async function assertCleanAuthGate(task, st) {{
  if (st.loggedOut || st.hasCaptcha) {{
    try {{ await task.handOff(); }} catch (_e) {{}}
    emit({{
      blocked: true,
      blockReason: st.hasCaptcha
        ? "CAPTCHA / anti-bot challenge detected on Gemini web; handed off to user in Ego Lite."
        : "Gemini web requires Google sign-in; handed off to user in Ego Lite.",
      status: st,
    }});
    return false;
  }}
  return true;
}}

async function readThinkingLevel(page) {{
  const hasBtn = await page.evaluate(() => Boolean(document.querySelector('button[data-test-id="bard-mode-menu-button"], bard-mode-switcher button')));
  if (!hasBtn) return null;
  await page.click('button[data-test-id="bard-mode-menu-button"]', {{ label: "open mode menu" }});
  await page.waitForTimeout(350);
  const clicked = await page.evaluate(() => {{
    const el = [...document.querySelectorAll("gem-menu-item")].find((x) => /thinking level|思考/i.test(x.innerText || ""));
    if (!el) return false;
    el.click();
    return true;
  }});
  let level = null;
  if (clicked) {{
    await page.waitForTimeout(350);
    level = await page.evaluate(() => {{
      const panes = [...document.querySelectorAll(".cdk-overlay-pane")];
      const pane = panes.at(-1);
      if (!pane) return null;
      const checked = [...pane.querySelectorAll('gem-menu-item[role="menuitemradio"][aria-checked="true"]')][0];
      if (!checked) return null;
      return (checked.innerText || "").trim().split(/\\r?\\n/)[0].trim();
    }});
  }}
  await page.keyboard.press("Escape");
  await page.waitForTimeout(150);
  await page.keyboard.press("Escape");
  await page.waitForTimeout(150);
  return level;
}}

async function waitComposerReady(page, timeoutMs = 15000) {{
  await page.waitForSelector('div.ql-editor[role="textbox"][contenteditable="true"], rich-textarea [contenteditable="true"]', {{
    state: "visible",
    timeout: timeoutMs,
  }});
}}

async function selectModelAndThinking(page, targetModel, targetThinking) {{
  let selectedModel = null;
  let selectedThinking = null;
  const modeBtnSel = 'button[data-test-id="bard-mode-menu-button"], bard-mode-switcher button';
  if (targetModel || targetThinking) {{
    await page.waitForSelector(modeBtnSel, {{ state: "visible", timeout: 12000 }});
  }}
  if (targetModel) {{
    const cur = await readPageStatus(page);
    if (cur.model && cur.model.toLowerCase().includes(targetModel.toLowerCase())) {{
      selectedModel = cur.model + " (already active)";
    }} else {{
      await page.click(modeBtnSel, {{ label: "open model selector" }});
      await page.waitForTimeout(450);
      const res = await page.evaluate((want) => {{
        const needle = want.toLowerCase();
        const items = [...document.querySelectorAll('gem-menu-item[role="menuitemradio"]')].filter((el) => {{
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        }});
        const hit = items.find((el) => (el.innerText || "").toLowerCase().includes(needle));
        if (!hit) return {{ ok: false, available: items.map((e) => (e.innerText || "").trim()) }};
        hit.click();
        return {{ ok: true, text: (hit.innerText || "").trim() }};
      }}, targetModel);
      if (!res.ok) {{
        await page.keyboard.press("Escape");
        throw new Error("Model not found: " + targetModel + "; available=" + JSON.stringify(res.available));
      }}
      selectedModel = res.text;
      await page.waitForTimeout(500);
    }}
  }}
  if (targetThinking) {{
    await page.click(modeBtnSel, {{ label: "open thinking level menu" }});
    await page.waitForTimeout(450);
    const opened = await page.evaluate(() => {{
      const el = [...document.querySelectorAll("gem-menu-item")].find((x) => /thinking level|思考/i.test(x.innerText || ""));
      if (!el) return false;
      el.click();
      return true;
    }});
    if (!opened) {{
      await page.keyboard.press("Escape");
      throw new Error("Thinking level submenu not available for current model");
    }}
    await page.waitForTimeout(450);
    const res = await page.evaluate((want) => {{
      const needle = want.toLowerCase();
      const pane = [...document.querySelectorAll(".cdk-overlay-pane")].at(-1);
      const items = pane
        ? [...pane.querySelectorAll('gem-menu-item[role="menuitemradio"]')].filter((el) => {{
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
          }})
        : [];
      const hit = items.find((el) => (el.innerText || "").toLowerCase().includes(needle));
      if (!hit) return {{ ok: false, available: items.map((e) => (e.innerText || "").trim()) }};
      hit.click();
      return {{ ok: true, text: (hit.innerText || "").trim() }};
    }}, targetThinking);
    if (!res.ok) {{
      await page.keyboard.press("Escape");
      await page.keyboard.press("Escape");
      throw new Error("Thinking level not found: " + targetThinking + "; available=" + JSON.stringify(res.available));
    }}
    selectedThinking = res.text;
    await page.waitForTimeout(350);
  }}
  return {{ selectedModel, selectedThinking }};
}}

async function enableTool(page, toolName) {{
  await page.click('button[aria-label="Upload & tools"]', {{ label: "open upload and tools menu" }});
  await page.waitForTimeout(400);
  const firstTry = await page.evaluate((want) => {{
    const needle = want.toLowerCase();
    const items = [...document.querySelectorAll('gem-menu-item[role="menuitemcheckbox"], gem-menu-item[role="menuitem"]')].filter((el) => {{
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    }});
    const direct = items.find((el) => (el.innerText || "").toLowerCase().includes(needle));
    if (direct) {{
      if (direct.getAttribute("aria-checked") !== "true") direct.click();
      return {{ found: true, already: direct.getAttribute("aria-checked") === "true" }};
    }}
    const more = items.find((el) => /more tools|更多工具/i.test(el.innerText || ""));
    if (more) {{
      more.click();
      return {{ found: false, openedMore: true }};
    }}
    return {{ found: false, openedMore: false }};
  }}, toolName);

  if (firstTry.found) {{
    await page.waitForTimeout(300);
    await page.keyboard.press("Escape");
    return true;
  }}
  if (firstTry.openedMore) {{
    await page.waitForTimeout(400);
    const secondTry = await page.evaluate((want) => {{
      const needle = want.toLowerCase();
      const pane = [...document.querySelectorAll(".cdk-overlay-pane")].at(-1);
      const items = pane
        ? [...pane.querySelectorAll('gem-menu-item[role="menuitemcheckbox"], gem-menu-item[role="menuitem"]')].filter((el) => {{
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
          }})
        : [];
      const hit = items.find((el) => (el.innerText || "").toLowerCase().includes(needle));
      if (!hit) return {{ found: false, available: items.map((e) => (e.innerText || "").trim()) }};
      if (hit.getAttribute("aria-checked") !== "true") hit.click();
      return {{ found: true }};
    }}, toolName);
    await page.waitForTimeout(300);
    await page.keyboard.press("Escape");
    await page.keyboard.press("Escape");
    if (!secondTry.found) {{
      throw new Error("Tool not found: " + toolName + "; available=" + JSON.stringify(secondTry.available));
    }}
    return true;
  }}
  await page.keyboard.press("Escape");
  throw new Error("Tool not found in Upload & tools menu: " + toolName);
}}

async function captureResponseTurn(page, turnIndex) {{
  return await page.evaluate(async (idx) => {{
    const resps = [...document.querySelectorAll("model-response")];
    const queries = [...document.querySelectorAll("user-query")];
    if (resps.length === 0) return {{ ok: false, reason: "no model-response elements found" }};
    const resolvedIdx = idx < 0 ? resps.length + idx : idx;
    if (resolvedIdx < 0 || resolvedIdx >= resps.length) {{
      return {{ ok: false, reason: `turnIndex ${{idx}} out of range (count=${{resps.length}})` }};
    }}
    const resp = resps[resolvedIdx];
    resp.scrollIntoView({{ block: "end", behavior: "instant" }});
    await new Promise((r) => setTimeout(r, 250));

    const btn = resp.querySelector('copy-button button, button[aria-label="Copy"], button[aria-label*="复制"]');
    let captured = null;
    let captureMethod = null;
    if (btn) {{
      const origWriteText = navigator.clipboard?.writeText?.bind(navigator.clipboard);
      const origWrite = navigator.clipboard?.write?.bind(navigator.clipboard);
      if (navigator.clipboard) {{
        navigator.clipboard.writeText = async (txt) => {{
          captured = txt;
          captureMethod = "clipboard.writeText";
        }};
        navigator.clipboard.write = async (items) => {{
          captureMethod = "clipboard.write";
          for (const item of items) {{
            if (item.types?.includes("text/plain")) {{
              const blob = await item.getType("text/plain");
              captured = await blob.text();
              break;
            }}
          }}
        }};
      }}
      const onCopy = (e) => {{
        const t = e.clipboardData?.getData("text/plain");
        if (t && !captured) {{
          captured = t;
          captureMethod = "copy-event";
        }}
      }};
      document.addEventListener("copy", onCopy, true);
      try {{
        btn.click();
        await new Promise((r) => setTimeout(r, 450));
      }} finally {{
        document.removeEventListener("copy", onCopy, true);
        if (navigator.clipboard) {{
          if (origWriteText) navigator.clipboard.writeText = origWriteText;
          if (origWrite) navigator.clipboard.write = origWrite;
        }}
      }}
    }}

    const domText = (resp.querySelector("message-content, .markdown, .model-response-text")?.innerText || "").trim();
    if (!captured && domText) {{
      captured = domText;
      captureMethod = "dom.innerText";
    }}
    const queryEl = queries[resolvedIdx] || null;
    const userPrompt = queryEl ? (queryEl.innerText || "").replace(/^You said\\s*/i, "").trim() : null;
    return {{
      ok: Boolean(captured),
      turnIndex: resolvedIdx,
      totalTurns: resps.length,
      captureMethod,
      markdown: captured || "",
      domTextLen: domText.length,
      userPrompt,
    }};
  }}, turnIndex);
}}
"""


def build_status_script(space_name: str, page_label: str, *, open_if_needed: bool, check_thinking: bool) -> str:
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage({json.dumps(open_if_needed)});
  const st = await readPageStatus(page);
  if (!(await assertCleanAuthGate(task, st))) {{
    // blocked payload already emitted
  }} else {{
    let thinkingLevel = null;
    if ({json.dumps(check_thinking)} && st.hasComposer) {{
      thinkingLevel = await readThinkingLevel(page);
    }}
    emit({{
      ok: true,
      spaceId: task.spaceId,
      spaceName: task.name,
      thinkingLevel,
      ...st,
    }});
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "STATUS_FAILED" }});
}}
"""


def build_list_conversations_script(space_name: str, page_label: str, *, limit: int) -> str:
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage(true);
  const st = await readPageStatus(page);
  if (await assertCleanAuthGate(task, st)) {{
    // Open sidebar if closed
    const needOpenSidebar = await page.evaluate(() => {{
      const b = document.querySelector('button[aria-label*="Open sidebar"], button[aria-label*="展开"], button[aria-label*="Main menu"]');
      if (!b) return false;
      const r = b.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    }});
    if (needOpenSidebar) {{
      await page.click('button[aria-label*="Open sidebar"], button[aria-label*="Main menu"]', {{ label: "open sidebar" }});
      await page.waitForTimeout(500);
    }}
    const data = await page.evaluate((maxItems) => {{
      const vis = (el) => {{
        const r = el.getBoundingClientRect();
        const s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
      }};
      const chats = [...document.querySelectorAll('a[href*="/app/"]')]
        .filter(vis)
        .map((a) => {{
          const href = a.getAttribute("href") || "";
          const m = href.match(/\\/app\\/([A-Za-z0-9_-]{{8,}})/);
          return m ? {{
            convId: m[1],
            href,
            url: "https://gemini.google.com" + (href.startsWith("/") ? href : "/" + href),
            title: (a.getAttribute("aria-label") || a.innerText || "").trim(),
          }} : null;
        }})
        .filter(Boolean)
        .slice(0, maxItems);

      const notebooks = [...document.querySelectorAll('a[href*="/notebook/"]')]
        .filter(vis)
        .map((a) => {{
          const href = a.getAttribute("href") || "";
          return {{
            href,
            url: "https://gemini.google.com" + (href.startsWith("/") ? href : "/" + href),
            title: (a.getAttribute("aria-label") || a.innerText || "").trim(),
          }};
        }})
        .slice(0, maxItems);

      return {{ chats, notebooks }};
    }}, {int(limit)});

    emit({{
      ok: true,
      spaceId: task.spaceId,
      currentUrl: st.url,
      currentConvId: st.convId,
      chatCount: data.chats.length,
      chats: data.chats,
      notebooks: data.notebooks,
    }});
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "LIST_CONVERSATIONS_FAILED" }});
}}
"""


def build_new_chat_script(
    space_name: str,
    page_label: str,
    *,
    temporary: bool,
    model: str | None,
    thinking: str | None,
) -> str:
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage(true);
  await page.goto(CFG.homeUrl);
  await waitComposerReady(page);
  let st = await readPageStatus(page);
  if (await assertCleanAuthGate(task, st)) {{
    if ({json.dumps(temporary)} && !st.temporaryChat) {{
      await page.waitForSelector("temp-chat-button button", {{ state: "visible", timeout: 10000 }});
      await page.click("temp-chat-button button", {{ label: "turn on temporary chat" }});
      await page.waitForTimeout(1000);
      await waitComposerReady(page);
    }}
    const sel = await selectModelAndThinking(page, {json.dumps(model)}, {json.dumps(thinking)});
    st = await readPageStatus(page);
    emit({{
      ok: true,
      spaceId: task.spaceId,
      selectedModel: sel.selectedModel,
      selectedThinking: sel.selectedThinking,
      ...st,
    }});
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "NEW_CHAT_FAILED" }});
}}
"""


def build_open_thread_script(
    space_name: str,
    page_label: str,
    *,
    conv_id: str | None,
    url: str | None,
    title_substr: str | None,
) -> str:
    target_url = url or (f"https://gemini.google.com/app/{conv_id}" if conv_id else None)
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage(true);
  let st = await readPageStatus(page);
  if (await assertCleanAuthGate(task, st)) {{
    let targetUrl = {json.dumps(target_url)};
    const titleSubstr = {json.dumps(title_substr)};
    if (!targetUrl && titleSubstr) {{
      const match = await page.evaluate((needle) => {{
        const low = needle.toLowerCase();
        const links = [...document.querySelectorAll('a[href*="/app/"]')];
        const hit = links.find((a) => ((a.getAttribute("aria-label") || a.innerText || "").toLowerCase().includes(low)));
        return hit ? hit.getAttribute("href") : null;
      }}, titleSubstr);
      if (!match) throw new Error("No sidebar conversation matching title: " + titleSubstr);
      targetUrl = match.startsWith("http") ? match : ("https://gemini.google.com" + (match.startsWith("/") ? match : "/" + match));
    }}
    if (!targetUrl) throw new Error("Provide --conv-id, --url, or --title");
    await page.goto(targetUrl);
    for (let i = 0; i < 16; i++) {{
      await page.waitForTimeout(500);
      st = await readPageStatus(page);
      if (st.responseCount > 0 || st.userQueryCount > 0) break;
    }}
    if (await assertCleanAuthGate(task, st)) {{
      emit({{
        ok: true,
        spaceId: task.spaceId,
        ...st,
      }});
    }}
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "OPEN_THREAD_FAILED" }});
}}
"""


def build_submit_script(
    space_name: str,
    page_label: str,
    *,
    prompt: str,
    files: list[str],
    model: str | None,
    thinking: str | None,
    tools: list[str],
    new_chat: bool,
    temporary: bool,
    expect_title: str | None,
    upload_timeout_sec: float,
) -> str:
    file_entries = [
        {
            "path": normalize_win_path_for_ego(f),
            "name": Path(f).name,
            "stem": Path(f).stem,
            "isMedia": Path(f).suffix.lower() in IMAGE_VIDEO_EXTS,
        }
        for f in files
    ]
    payload = json.dumps({
        "prompt": prompt,
        "files": file_entries,
        "model": model,
        "thinking": thinking,
        "tools": tools,
        "newChat": new_chat,
        "temporary": temporary,
        "expectTitle": expect_title,
        "uploadTimeoutMs": int(upload_timeout_sec * 1000),
    }, ensure_ascii=False)

    return _js_common_preamble(space_name, page_label) + f"""
const REQ = {payload};
try {{
  const {{ task, page }} = await openGeminiPage(true);
  if (REQ.newChat) {{
    await page.goto(CFG.homeUrl);
    await waitComposerReady(page);
  }}
  let st = await readPageStatus(page);
  if (await assertCleanAuthGate(task, st)) {{
    if (st.hasStop) {{
      throw new Error("Gemini is currently generating (hasStop=true); refusing to interrupt.");
    }}
    if (REQ.expectTitle && !(st.title || "").toLowerCase().includes(REQ.expectTitle.toLowerCase())) {{
      throw new Error(`Expected title containing '${{REQ.expectTitle}}', got '${{st.title}}'`);
    }}
    if (REQ.temporary && !st.temporaryChat) {{
      await page.waitForSelector("temp-chat-button button", {{ state: "visible", timeout: 10000 }});
      await page.click("temp-chat-button button", {{ label: "turn on temporary chat" }});
      await page.waitForTimeout(1000);
      await waitComposerReady(page);
    }}
    const sel = await selectModelAndThinking(page, REQ.model, REQ.thinking);
    for (const t of REQ.tools) {{
      await enableTool(page, t);
    }}

    // Attach files if requested
    const attached = [];
    if (REQ.files.length > 0) {{
      const docFiles = REQ.files.filter((f) => !f.isMedia);
      const mediaFiles = REQ.files.filter((f) => f.isMedia);
      if (docFiles.length > 0) {{
        await page.setInputFiles('input[type="file"][accept*=".txt"] >> nth=0', docFiles.map((f) => f.path));
      }}
      if (mediaFiles.length > 0) {{
        const hasMediaInput = await page.evaluate(() => Boolean(document.querySelector('input[type="file"][accept*="image/*"]')));
        const selInput = hasMediaInput ? 'input[type="file"][accept*="image/*"] >> nth=0' : 'input[type="file"][accept*=".txt"] >> nth=0';
        await page.setInputFiles(selInput, mediaFiles.map((f) => f.path));
      }}

      const deadline = Date.now() + REQ.uploadTimeoutMs;
      let readyBtns = [];
      while (Date.now() < deadline) {{
        await page.waitForTimeout(500);
        readyBtns = await page.evaluate(() => {{
          const inp = document.querySelector("input-area-v2") || document.body;
          return [...inp.querySelectorAll('button[aria-label^="close "], button[aria-label^="Remove "], button[aria-label*="移除"]')]
            .filter((b) => {{ const r = b.getBoundingClientRect(); return r.width > 0 && r.height > 0; }})
            .map((b) => b.getAttribute("aria-label") || "");
        }});
        if (readyBtns.length >= REQ.files.length) break;
      }}
      if (readyBtns.length < REQ.files.length) {{
        throw new Error(`Timed out waiting for file attachment chips (expected ${{REQ.files.length}}, got ${{readyBtns.length}}: ${{JSON.stringify(readyBtns)}})`);
      }}
      attached.push(...readyBtns);
    }}

    const pre = await readPageStatus(page);
    await page.click('div.ql-editor[role="textbox"][contenteditable="true"]', {{ label: "focus Gemini composer" }});
    await page.waitForTimeout(200);
    await page.keyboard.insertText(REQ.prompt);
    await page.waitForTimeout(450);

    const insertedLen = await page.evaluate(() => {{
      const ed = document.querySelector('div.ql-editor[role="textbox"][contenteditable="true"]');
      return ed ? (ed.innerText || "").trim().length : 0;
    }});
    if (insertedLen === 0) {{
      throw new Error("Composer textbox remained empty after keyboard.insertText");
    }}

    const sendSel = await page.evaluate(() => {{
      const inp = document.querySelector("input-area-v2") || document.body;
      const btns = [...inp.querySelectorAll("button")].filter((b) => {{
        const r = b.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && !b.disabled && b.getAttribute("aria-disabled") !== "true";
      }});
      const hit = btns.find((b) => /send message|send|发送/i.test(b.getAttribute("aria-label") || ""));
      return hit ? (hit.getAttribute("aria-label") || "Send message") : null;
    }});
    if (!sendSel) {{
      throw new Error("Enabled Send button not found inside input-area-v2");
    }}
    await page.click(`button[aria-label="${{sendSel.replace(/"/g, '\\\\"')}}"]`, {{ label: "send Gemini prompt" }});

    let post = pre;
    let started = false;
    for (let i = 0; i < 20; i++) {{
      await page.waitForTimeout(500);
      post = await readPageStatus(page);
      if (post.hasStop || post.userQueryCount > pre.userQueryCount || post.responseCount > pre.responseCount) {{
        started = true;
        break;
      }}
    }}
    emit({{
      ok: true,
      submitted: started,
      spaceId: task.spaceId,
      prevUserQueryCount: pre.userQueryCount,
      prevResponseCount: pre.responseCount,
      selectedModel: sel.selectedModel,
      selectedThinking: sel.selectedThinking,
      attachedChips: attached,
      insertedLen,
      ...post,
    }});
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "SUBMIT_FAILED" }});
}}
"""


def build_poll_script(
    space_name: str,
    page_label: str,
    *,
    after_response_count: int | None,
    wait_sec: float,
    interval_sec: float,
) -> str:
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage(false);
  const afterCount = {json.dumps(after_response_count)};
  const deadline = Date.now() + {int(max(0.0, wait_sec) * 1000)};
  const stepMs = {int(max(0.5, interval_sec) * 1000)};

  let st = await readPageStatus(page);
  while (true) {{
    if (!(await assertCleanAuthGate(task, st))) {{
      break;
    }}
    const isNew = afterCount === null ? (st.responseCount > 0) : (st.responseCount > afterCount);
    const done = Boolean(isNew && !st.hasStop && st.lastHasCopy && st.lastResponseLen > 0);
    if (done || Date.now() >= deadline) {{
      emit({{
        ok: true,
        spaceId: task.spaceId,
        afterResponseCount: afterCount,
        isNew,
        turnComplete: done,
        ...st,
      }});
      break;
    }}
    await page.waitForTimeout(stepMs);
    st = await readPageStatus(page);
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "POLL_FAILED" }});
}}
"""


def build_harvest_script(
    space_name: str,
    page_label: str,
    *,
    turn_index: int,
    allow_partial: bool,
) -> str:
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage(false);
  const st = await readPageStatus(page);
  if (await assertCleanAuthGate(task, st)) {{
    if (st.hasStop && !{json.dumps(allow_partial)}) {{
      throw new Error("Gemini is still generating (hasStop=true); wait for turnComplete or pass --allow-partial.");
    }}
    const cap = await captureResponseTurn(page, {int(turn_index)});
    if (!cap.ok) {{
      throw new Error("Harvest capture failed: " + cap.reason);
    }}
    emit({{
      ok: true,
      spaceId: task.spaceId,
      url: st.url,
      convId: st.convId,
      title: st.title,
      model: st.model,
      temporaryChat: st.temporaryChat,
      hasStop: st.hasStop,
      ...cap,
    }});
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "HARVEST_FAILED" }});
}}
"""


def build_harvest_thread_script(
    space_name: str,
    page_label: str,
    *,
    allow_partial: bool,
) -> str:
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const {{ task, page }} = await openGeminiPage(false);
  const st = await readPageStatus(page);
  if (await assertCleanAuthGate(task, st)) {{
    if (st.hasStop && !{json.dumps(allow_partial)}) {{
      throw new Error("Gemini is still generating (hasStop=true); wait for turnComplete or pass --allow-partial.");
    }}
    const turns = [];
    for (let i = 0; i < st.responseCount; i++) {{
      const cap = await captureResponseTurn(page, i);
      if (cap.ok) turns.push(cap);
    }}
    emit({{
      ok: true,
      spaceId: task.spaceId,
      url: st.url,
      convId: st.convId,
      title: st.title,
      model: st.model,
      temporaryChat: st.temporaryChat,
      turnCount: turns.length,
      turns,
    }});
  }}
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "HARVEST_THREAD_FAILED" }});
}}
"""


def build_finish_script(space_name: str, page_label: str, *, keep_page: bool) -> str:
    keep = [page_label] if keep_page else []
    return _js_common_preamble(space_name, page_label) + f"""
try {{
  const task = await taskSpace(CFG.spaceName);
  const spaceId = task.spaceId;
  await task.finish({{ keep: {json.dumps(keep)} }});
  emit({{ ok: true, finished: true, spaceId, keptPages: {json.dumps(keep)} }});
}} catch (err) {{
  emit({{ error: String(err && err.stack ? err.stack : err), errorCode: "FINISH_FAILED" }});
}}
"""


def write_verbatim_markdown_with_ledger(
    out_md: Path,
    verbatim_body: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    """Write verbatim Markdown + SHA-256 integrity ledger and verify prefix on readback."""
    out_md.parent.mkdir(parents=True, exist_ok=True)
    body_bytes = verbatim_body.encode("utf-8")
    prefix_bytes = len(body_bytes)
    prefix_sha256 = sha256_bytes(body_bytes)
    harvested_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ledger_lines = [
        LEDGER_SEPARATOR.lstrip("\n"),
        f"- `HARVESTED_UTC`: `{harvested_utc}`",
        f"- `SOURCE_URL`: `{metadata.get('url') or ''}`",
        f"- `CONV_ID`: `{metadata.get('convId') or 'temporary'}`",
        f"- `TITLE`: `{metadata.get('title') or ''}`",
        f"- `MODEL`: `{metadata.get('model') or ''}`",
        f"- `TURN_INDEX`: `{metadata.get('turnIndex')}` / `{metadata.get('totalTurns')}`",
        f"- `CAPTURE_METHOD`: `{metadata.get('captureMethod') or ''}`",
        f"- `VERBATIM_PREFIX_BYTES`: `{prefix_bytes}`",
        f"- `VERBATIM_PREFIX_SHA256`: `{prefix_sha256}`",
        "",
    ]
    full_bytes = body_bytes + "\n\n".encode("utf-8") + "\n".join(ledger_lines).encode("utf-8")
    out_md.write_bytes(full_bytes)

    readback = out_md.read_bytes()
    readback_sha = sha256_bytes(readback[:prefix_bytes])
    verified = readback_sha == prefix_sha256
    if not verified:
        raise GeminiWebError(
            "Verbatim prefix SHA-256 readback mismatch",
            code="SHA256_MISMATCH",
            details={"expected": prefix_sha256, "actual": readback_sha},
        )
    return {
        "outMd": str(out_md.resolve()),
        "harvestedUtc": harvested_utc,
        "verbatimPrefixBytes": prefix_bytes,
        "verbatimPrefixSha256": prefix_sha256,
        "prefixVerified": verified,
    }


def _print_json(data: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    script = build_status_script(
        args.space_name,
        args.page_label,
        open_if_needed=args.open_if_needed,
        check_thinking=args.check_thinking,
    )
    if args.dry_run:
        return {"dryRun": True, "subcommand": "status", "spaceName": args.space_name, "openIfNeeded": args.open_if_needed}
    res, notices = run_ego_script(script, timeout_sec=args.timeout_sec)
    if notices:
        res["egoNotices"] = notices
    return res


def cmd_list_conversations(args: argparse.Namespace) -> dict[str, Any]:
    script = build_list_conversations_script(args.space_name, args.page_label, limit=args.limit)
    if args.dry_run:
        return {"dryRun": True, "subcommand": "list-conversations", "limit": args.limit}
    res, notices = run_ego_script(script, timeout_sec=args.timeout_sec)
    if notices:
        res["egoNotices"] = notices
    return res


def cmd_new_chat(args: argparse.Namespace) -> dict[str, Any]:
    model = canonical_model_name(args.model)
    thinking = canonical_thinking_level(args.thinking)
    script = build_new_chat_script(
        args.space_name,
        args.page_label,
        temporary=args.temporary,
        model=model,
        thinking=thinking,
    )
    if args.dry_run:
        return {"dryRun": True, "subcommand": "new-chat", "temporary": args.temporary, "model": model, "thinking": thinking}
    res, notices = run_ego_script(script, timeout_sec=args.timeout_sec)
    if notices:
        res["egoNotices"] = notices
    return res


def cmd_open_thread(args: argparse.Namespace) -> dict[str, Any]:
    if not (args.conv_id or args.url or args.title):
        raise GeminiWebError("Provide at least one of --conv-id, --url, or --title", code="INVALID_ARGS")
    script = build_open_thread_script(
        args.space_name,
        args.page_label,
        conv_id=args.conv_id,
        url=args.url,
        title_substr=args.title,
    )
    if args.dry_run:
        return {"dryRun": True, "subcommand": "open-thread", "convId": args.conv_id, "url": args.url, "title": args.title}
    res, notices = run_ego_script(script, timeout_sec=args.timeout_sec)
    if notices:
        res["egoNotices"] = notices
    return res


def cmd_submit(args: argparse.Namespace) -> dict[str, Any]:
    if bool(args.prompt) == bool(args.prompt_file):
        raise GeminiWebError("Provide exactly one of --prompt or --prompt-file", code="INVALID_ARGS")
    if args.prompt_file:
        p = Path(args.prompt_file)
        if not p.is_file():
            raise GeminiWebError(f"Prompt file not found: {p}", code="FILE_NOT_FOUND")
        prompt_text = p.read_text(encoding="utf-8")
    else:
        prompt_text = args.prompt
    if not prompt_text.strip():
        raise GeminiWebError("Prompt text is empty", code="EMPTY_PROMPT")

    files = list(args.file or [])
    for f in files:
        fp = Path(f)
        if not fp.is_file():
            raise GeminiWebError(f"Attachment file not found: {fp}", code="FILE_NOT_FOUND")

    model = canonical_model_name(args.model)
    thinking = canonical_thinking_level(args.thinking)
    tools = [canonical_tool_name(t) for t in (args.tool or [])]

    script = build_submit_script(
        args.space_name,
        args.page_label,
        prompt=prompt_text,
        files=files,
        model=model,
        thinking=thinking,
        tools=tools,
        new_chat=args.new_chat,
        temporary=args.temporary,
        expect_title=args.expect_title,
        upload_timeout_sec=args.upload_timeout_sec,
    )
    if args.dry_run:
        return {
            "dryRun": True,
            "subcommand": "submit",
            "promptChars": len(prompt_text),
            "promptSha256": sha256_text(prompt_text),
            "files": [normalize_win_path_for_ego(f) for f in files],
            "model": model,
            "thinking": thinking,
            "tools": tools,
            "newChat": args.new_chat,
            "temporary": args.temporary,
        }
    res, notices = run_ego_script(script, timeout_sec=max(args.timeout_sec, args.upload_timeout_sec + 45))
    res["promptChars"] = len(prompt_text)
    res["promptSha256"] = sha256_text(prompt_text)
    if notices:
        res["egoNotices"] = notices
    return res


def cmd_poll(args: argparse.Namespace) -> dict[str, Any]:
    script = build_poll_script(
        args.space_name,
        args.page_label,
        after_response_count=args.after_response_count,
        wait_sec=args.wait_sec,
        interval_sec=args.interval_sec,
    )
    if args.dry_run:
        return {
            "dryRun": True,
            "subcommand": "poll",
            "afterResponseCount": args.after_response_count,
            "waitSec": args.wait_sec,
            "intervalSec": args.interval_sec,
        }
    res, notices = run_ego_script(script, timeout_sec=max(args.timeout_sec, args.wait_sec + 30))
    if notices:
        res["egoNotices"] = notices
    return res


def cmd_harvest(args: argparse.Namespace) -> dict[str, Any]:
    script = build_harvest_script(
        args.space_name,
        args.page_label,
        turn_index=args.turn_index,
        allow_partial=args.allow_partial,
    )
    if args.dry_run:
        return {
            "dryRun": True,
            "subcommand": "harvest",
            "turnIndex": args.turn_index,
            "outMd": args.out_md,
            "outJson": args.out_json,
        }
    res, notices = run_ego_script(script, timeout_sec=args.timeout_sec)
    markdown = res.get("markdown") or ""
    res["verbatimBytes"] = len(markdown.encode("utf-8"))
    res["verbatimSha256"] = sha256_text(markdown)

    if args.out_md:
        ledger = write_verbatim_markdown_with_ledger(Path(args.out_md), markdown, res)
        res["ledger"] = ledger
    if args.out_json:
        jp = Path(args.out_json)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        res["outJson"] = str(jp.resolve())
    if notices:
        res["egoNotices"] = notices
    if not args.include_body_in_stdout and args.out_md:
        res["markdownPreview"] = markdown[:300]
        res.pop("markdown", None)
    return res


def cmd_harvest_thread(args: argparse.Namespace) -> dict[str, Any]:
    script = build_harvest_thread_script(
        args.space_name,
        args.page_label,
        allow_partial=args.allow_partial,
    )
    if args.dry_run:
        return {
            "dryRun": True,
            "subcommand": "harvest-thread",
            "outMd": args.out_md,
            "outJson": args.out_json,
        }
    res, notices = run_ego_script(script, timeout_sec=max(args.timeout_sec, 120.0))
    turns = res.get("turns") or []
    parts: list[str] = []
    for t in turns:
        idx = t.get("turnIndex", 0)
        parts.append(f"## Turn {idx + 1}\n")
        if t.get("userPrompt"):
            parts.append("### User\n\n" + t["userPrompt"].strip() + "\n")
        parts.append("### Gemini\n\n" + (t.get("markdown") or "").strip() + "\n")
    combined_md = "\n".join(parts).strip() + "\n"
    res["combinedBytes"] = len(combined_md.encode("utf-8"))
    res["combinedSha256"] = sha256_text(combined_md)

    if args.out_md:
        meta = {
            **res,
            "turnIndex": f"0..{max(0, len(turns) - 1)}",
            "totalTurns": len(turns),
            "captureMethod": ",".join(sorted({str(t.get("captureMethod")) for t in turns})),
        }
        res["ledger"] = write_verbatim_markdown_with_ledger(Path(args.out_md), combined_md, meta)
    if args.out_json:
        jp = Path(args.out_json)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        res["outJson"] = str(jp.resolve())
    if notices:
        res["egoNotices"] = notices
    if not args.include_body_in_stdout and args.out_md:
        res["turns"] = [
            {k: v for k, v in t.items() if k not in ("markdown", "userPrompt")}
            for t in turns
        ]
    return res


def cmd_finish(args: argparse.Namespace) -> dict[str, Any]:
    script = build_finish_script(args.space_name, args.page_label, keep_page=args.keep_page)
    if args.dry_run:
        return {"dryRun": True, "subcommand": "finish", "spaceName": args.space_name, "keepPage": args.keep_page}
    res, notices = run_ego_script(script, timeout_sec=args.timeout_sec)
    if notices:
        res["egoNotices"] = notices
    return res


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gemini_web_consult.py",
        description="ego-browser CLI for consulting Google Gemini web (https://gemini.google.com)",
    )
    p.add_argument("--space-name", default=DEFAULT_SPACE_NAME, help="Persistent ego-browser TaskSpace name")
    p.add_argument("--page-label", default=DEFAULT_PAGE_LABEL, help="Page label inside the TaskSpace")
    p.add_argument("--timeout-sec", type=float, default=90.0, help="Subprocess timeout in seconds")
    p.add_argument("--dry-run", action="store_true", help="Print planned action JSON without touching browser")

    sub = p.add_subparsers(dest="subcommand", required=True)

    sp = sub.add_parser("status", help="Inspect URL, model, hasStop, turnComplete, and auth/CAPTCHA state")
    sp.add_argument("--open-if-needed", action="store_true", help="Navigate p1 to https://gemini.google.com/app if not already on Gemini")
    sp.add_argument("--check-thinking", action="store_true", help="Briefly open mode menu to read Thinking level (Low/Medium/High)")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("list-conversations", help="List recent Gemini chats and Notebooks from sidebar")
    sp.add_argument("--limit", type=int, default=30)
    sp.set_defaults(func=cmd_list_conversations)

    sp = sub.add_parser("new-chat", help="Open a new Gemini chat and optionally set temporary mode, model, thinking level")
    sp.add_argument("--temporary", action="store_true", help="Enable Temporary chat so history is not polluted")
    sp.add_argument("--model", help="Model name/alias: Auto, Hydrogen, Neon, Carbon")
    sp.add_argument("--thinking", help="Thinking level: Low, Medium, High")
    sp.set_defaults(func=cmd_new_chat)

    sp = sub.add_parser("open-thread", help="Open an existing Gemini conversation by ID, URL, or sidebar title substring")
    sp.add_argument("--conv-id")
    sp.add_argument("--url")
    sp.add_argument("--title")
    sp.set_defaults(func=cmd_open_thread)

    sp = sub.add_parser("submit", help="Verify gates, attach files, insert prompt, and click Send")
    sp.add_argument("--prompt", help="Inline prompt text")
    sp.add_argument("--prompt-file", help="Path to UTF-8 prompt file")
    sp.add_argument("--file", action="append", help="Local file to attach (repeatable)")
    sp.add_argument("--model", help="Optional model to switch to before sending")
    sp.add_argument("--thinking", help="Optional thinking level (Low/Medium/High)")
    sp.add_argument("--tool", action="append", help="Optional tool toggle (Deep research, Canvas, Search Google, ...)")
    sp.add_argument("--new-chat", action="store_true", help="Navigate to /app before sending")
    sp.add_argument("--temporary", action="store_true", help="Enable Temporary chat before sending")
    sp.add_argument("--expect-title", help="Require page title to contain this substring before sending")
    sp.add_argument("--upload-timeout-sec", type=float, default=45.0, help="Wait timeout for attachment chips")
    sp.set_defaults(func=cmd_submit)

    sp = sub.add_parser("poll", help="Read-only check of hasStop, responseCount, and turnComplete (never clicks Stop)")
    sp.add_argument("--after-response-count", type=int, default=None, help="Previous responseCount before submit")
    sp.add_argument("--wait-sec", type=float, default=0.0, help="Bounded wait seconds (0 = single-shot check)")
    sp.add_argument("--interval-sec", type=float, default=4.0, help="Poll cadence when --wait-sec > 0")
    sp.set_defaults(func=cmd_poll)

    sp = sub.add_parser("harvest", help="Capture verbatim Markdown via non-destructive Copy spy and write SHA-256 ledger")
    sp.add_argument("--turn-index", type=int, default=-1, help="Response index (-1 = latest)")
    sp.add_argument("--out-md", help="Write verbatim Markdown + Provenance SHA-256 ledger to path")
    sp.add_argument("--out-json", help="Write full harvest JSON metadata to path")
    sp.add_argument("--allow-partial", action="store_true", help="Allow harvest even if hasStop=true")
    sp.add_argument("--include-body-in-stdout", action="store_true", help="Include full markdown body in stdout JSON even when --out-md is set")
    sp.set_defaults(func=cmd_harvest)

    sp = sub.add_parser("harvest-thread", help="Harvest all turns in the active conversation chronologically")
    sp.add_argument("--out-md", help="Write chronological thread Markdown + SHA-256 ledger to path")
    sp.add_argument("--out-json", help="Write full JSON archive to path")
    sp.add_argument("--allow-partial", action="store_true")
    sp.add_argument("--include-body-in-stdout", action="store_true")
    sp.set_defaults(func=cmd_harvest_thread)

    sp = sub.add_parser("finish", help="Close the dedicated ego-browser TaskSpace when completely done")
    sp.add_argument("--keep-page", action="store_true", help="Keep the p1 tab open for the user")
    sp.set_defaults(func=cmd_finish)

    return p


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.func(args)
        _print_json(result)
        return 0
    except GeminiWebError as exc:
        _print_json({
            "ok": False,
            "error": str(exc),
            "errorCode": exc.code,
            "details": exc.details,
        })
        return 2 if exc.code == "BLOCKED" else 1
    except Exception as exc:
        _print_json({
            "ok": False,
            "error": str(exc),
            "errorCode": "UNEXPECTED_ERROR",
        })
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
