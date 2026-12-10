#!/usr/bin/env python3
"""Stdlib Python 3.10+ Chrome DevTools Protocol (CDP) CLI for Cloud ChatGPT Pro audits."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_PORT = 9224
DEFAULT_EXE = "chatgpt-desktop.exe"
SANDBOX_RE = re.compile(r"sandbox:(/[^\s\)\]\">`<']+)")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> tuple[int, str]:
    """Return (byte_size, sha256_hex) for a local file."""
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(65536):
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def format_progress_bar(done: int, total: int, width: int = 20) -> str:
    """Format a fixed-width ASCII progress bar string and percentage."""
    if total <= 0:
        return f"[{'-' * width}]   0% (0/0)"
    clamped = max(0, min(done, total))
    filled = int(round((clamped / total) * width))
    pct = int((clamped / total) * 100)
    bar = "#" * filled + "." * (width - filled)
    return f"[{bar}] {pct:3d}% ({clamped}/{total})"


class ProgressReporter:
    """Emit flushed single-line progress updates to stderr and optional JSON sidecar."""

    def __init__(
        self,
        stage: str,
        total: int = 0,
        *,
        progress_file: str | Path | None = None,
        enabled: bool = True,
        min_interval_sec: float = 4.0,
    ) -> None:
        self.stage = stage
        self.total = max(0, int(total))
        self.done = 0
        self.enabled = enabled
        self.min_interval_sec = min_interval_sec
        self.start_ts = time.monotonic()
        self._last_emit_ts = 0.0
        self._last_msg = ""
        self.progress_path = Path(progress_file) if progress_file else None

    def emit(
        self,
        done: int,
        total: int | None = None,
        detail: str = "",
        *,
        force: bool = False,
    ) -> None:
        if total is not None:
            self.total = max(0, int(total))
        self.done = max(0, int(done))
        now = time.monotonic()
        elapsed = int(now - self.start_ts)
        bar = format_progress_bar(self.done, self.total)
        line = f"[{self.stage}] {bar} +{elapsed}s" + (f" | {detail}" if detail else "")
        should_emit = force or (line != self._last_msg and (now - self._last_emit_ts) >= self.min_interval_sec)
        if not should_emit:
            return
        self._last_emit_ts = now
        self._last_msg = line
        if self.enabled:
            print(line, file=sys.stderr, flush=True)
        if self.progress_path:
            payload = {
                "stage": self.stage,
                "done": self.done,
                "total": self.total,
                "pct": int((self.done / self.total) * 100) if self.total > 0 else 0,
                "elapsed_sec": elapsed,
                "detail": detail,
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            }
            self.progress_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.progress_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.progress_path)


def http_json(url: str, timeout: float = 5.0) -> Any:
    """Fetch and decode JSON from a local CDP HTTP endpoint."""
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def is_ignored_overlay_url(url: str) -> bool:
    """Return True for ChatGPT.exe overlay or detached windows that must be skipped."""
    return "avatar-overlay" in url or "detached-window" in url


def select_main_target(targets: list[dict[str, Any]], target_id: str | None = None) -> dict[str, Any]:
    """Resolve the ChatGPT.exe main SPA page target from /json/list."""
    if target_id:
        for t in targets:
            if t.get("id") == target_id:
                return t
        raise RuntimeError(f"Main target id {target_id!r} not found in /json/list")

    pages = [t for t in targets if t.get("type") == "page" and not is_ignored_overlay_url(t.get("url", ""))]
    for t in pages:
        if t.get("url") == "app://-/index.html":
            return t
    for t in pages:
        u = t.get("url", "")
        if u.startswith("app://-/index.html"):
            return t
    raise RuntimeError("No main page target (type='page', url='app://-/index.html') found in /json/list")


def select_auth_target(targets: list[dict[str, Any]], target_id: str | None = None) -> dict[str, Any]:
    """Resolve the chatgpt.com/api/auth webview (or https://chatgpt.com fallback) target from /json/list."""
    if target_id:
        for t in targets:
            if t.get("id") == target_id:
                return t
        raise RuntimeError(f"Auth target id {target_id!r} not found in /json/list")

    matches = [t for t in targets if "chatgpt.com/api/auth" in t.get("url", "")]
    for t in matches:
        if t.get("type") == "webview":
            return t
    if matches:
        return matches[0]

    fallback = [
        t
        for t in targets
        if (t.get("url", "") == "https://chatgpt.com" or t.get("url", "").startswith("https://chatgpt.com/"))
    ]
    for t in fallback:
        if t.get("type") == "webview":
            return t
    for t in fallback:
        if t.get("type") == "page":
            return t
    if fallback:
        return fallback[0]
    raise RuntimeError("No auth webview target ('chatgpt.com/api/auth' or 'https://chatgpt.com/') found in /json/list")


def select_api_target(
    targets: list[dict[str, Any]],
    main_t: dict[str, Any],
    auth_target_id: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Resolve (api_target, transport_mode), falling back to MXC main_target when no auth webview is mounted."""
    try:
        return select_auth_target(targets, auth_target_id), "auth_webview"
    except RuntimeError:
        if auth_target_id:
            raise
        if str(main_t.get("url") or "").startswith("app://-/index.html"):
            return main_t, "mxc_main_target"
        raise


MXC_REQUEST_HELPER_JS = """
const __resolveMxcRequest = async () => {
  const modSrc = Array.from(document.querySelectorAll("script[type=module][src]")).map(s => s.src).pop();
  if (!modSrc) throw new Error("No module script[src] found in app://-/index.html");
  const mod = await import(modSrc);
  const req = mod && mod.__webpack_require__;
  if (!req || !req.c) throw new Error("__webpack_require__.c unavailable in MXC bundle");
  const exportsList = Object.values(req.c).map(x => x && x.exports).filter(Boolean);
  const reqMod = exportsList.find(x => x.Request && typeof x.Request.safeGet === "function");
  if (!reqMod) throw new Error("MXC Request.safeGet module not loaded yet; open a Cloud ChatGPT thread first");
  const svcMod = exportsList.find(x => x.appServices && x.appServices.httpFetch);
  return { Request: reqMod.Request, httpFetch: svcMod ? svcMod.appServices.httpFetch : null };
};
"""


def extract_sandbox_paths(*texts: str) -> list[str]:
    """Extract unique sandbox:/... paths from one or more markdown/text payloads."""
    found: list[str] = []
    for src in texts:
        if not src:
            continue
        for match in SANDBOX_RE.findall(src):
            if match not in found:
                found.append(match)
    return found


def _extract_message_text(content: dict[str, Any]) -> str:
    """Extract readable text/code from a ChatGPT message content object."""
    if not isinstance(content, dict):
        return ""
    parts = content.get("parts")
    if isinstance(parts, list) and parts:
        chunks: list[str] = []
        for p in parts:
            if isinstance(p, str):
                chunks.append(p)
            elif isinstance(p, dict):
                txt = p.get("text")
                if isinstance(txt, str) and txt:
                    chunks.append(txt)
                elif p.get("asset_pointer"):
                    chunks.append(f"[asset: {p.get('asset_pointer')}]")
                else:
                    chunks.append(json.dumps(p, ensure_ascii=False))
        joined = "\n".join(chunks)
        if joined:
            return joined
    for key in ("text", "result", "content"):
        val = content.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


def extract_node_sandbox_paths(node: dict[str, Any]) -> list[str]:
    """Extract sandbox:/... paths across both visible parts/text and message.metadata."""
    msg = node.get("message") or {}
    if not isinstance(msg, dict):
        return []
    content = msg.get("content") or {}
    meta = msg.get("metadata") or {}
    text = _extract_message_text(content) if isinstance(content, dict) else ""
    raw_content = json.dumps(content, ensure_ascii=False) if content else ""
    raw_meta = json.dumps(meta, ensure_ascii=False) if meta else ""
    return extract_sandbox_paths(text, raw_content, raw_meta)


def _node_matches_msg_id(node: dict[str, Any], target_id: str) -> bool:
    if node.get("id") == target_id:
        return True
    msg = node.get("message")
    return isinstance(msg, dict) and msg.get("id") == target_id


def reconstruct_conversation_chain(conv: dict[str, Any], after_msg_id: str | None = None) -> dict[str, Any]:
    """Reconstruct chronological active branch from mapping and optionally slice after after_msg_id."""
    mapping = conv.get("mapping") or {}
    current_node = conv.get("current_node")
    if not isinstance(mapping, dict) or not current_node or current_node not in mapping:
        raise RuntimeError(f"Conversation missing valid current_node ({current_node!r}) in mapping")

    rev_chain: list[dict[str, Any]] = []
    visited: set[str] = set()
    cur: str | None = current_node
    while cur and cur in mapping and cur not in visited:
        visited.add(cur)
        node = mapping[cur]
        if isinstance(node, dict):
            node_copy = dict(node)
            node_copy.setdefault("id", cur)
            rev_chain.append(node_copy)
            cur = node.get("parent")
        else:
            break
    full_chain = list(reversed(rev_chain))

    slice_mode = "full"
    sliced_nodes = full_chain
    if after_msg_id:
        exact_idx: int | None = None
        for i, node in enumerate(full_chain):
            if _node_matches_msg_id(node, after_msg_id):
                exact_idx = i
                break
        if exact_idx is not None:
            sliced_nodes = full_chain[exact_idx + 1 :]
            slice_mode = "after_exact"
        else:
            branch_node_id: str | None = None
            if after_msg_id in mapping:
                branch_node_id = after_msg_id
            else:
                for nid, nobj in mapping.items():
                    if isinstance(nobj, dict) and _node_matches_msg_id(nobj, after_msg_id):
                        branch_node_id = nid
                        break
            if branch_node_id:
                active_ids = {n.get("id"): i for i, n in enumerate(full_chain)}
                lca_id: str | None = None
                lca_idx: int | None = None
                seen_branch: set[str] = set()
                bcur: str | None = branch_node_id
                while bcur and bcur in mapping and bcur not in seen_branch:
                    seen_branch.add(bcur)
                    if bcur in active_ids:
                        lca_id = bcur
                        lca_idx = active_ids[bcur]
                        break
                    bcur = (mapping[bcur] or {}).get("parent") if isinstance(mapping[bcur], dict) else None
                if lca_idx is not None and lca_id is not None:
                    sliced_nodes = full_chain[lca_idx + 1 :]
                    slice_mode = f"after_branch_lca:{lca_id}"
                else:
                    slice_mode = "after_id_not_found_full_fallback"
            else:
                slice_mode = "after_id_not_found_full_fallback"

    turns: list[dict[str, Any]] = []
    for node in sliced_nodes:
        msg = node.get("message")
        if not isinstance(msg, dict):
            continue
        author = msg.get("author") or {}
        role = author.get("role") if isinstance(author, dict) else None
        if role not in {"user", "assistant", "tool"}:
            continue
        content = msg.get("content") or {}
        ctype = content.get("content_type") if isinstance(content, dict) else ""
        meta = msg.get("metadata") or {}
        if not isinstance(meta, dict):
            meta = {}
        text = _extract_message_text(content) if isinstance(content, dict) else ""
        attachments = [
            {
                "id": a.get("id"),
                "name": a.get("name"),
                "size": a.get("size"),
                "mime_type": a.get("mimeType") or a.get("mime_type"),
            }
            for a in (meta.get("attachments") or [])
            if isinstance(a, dict)
        ]
        sandbox_paths = extract_node_sandbox_paths(node)
        if not text.strip() and not attachments and not sandbox_paths:
            continue
        turns.append(
            {
                "node_id": node.get("id"),
                "msg_id": msg.get("id") or node.get("id"),
                "role": role,
                "author_name": author.get("name") if isinstance(author, dict) else None,
                "recipient": msg.get("recipient"),
                "content_type": ctype or "",
                "create_time": msg.get("create_time"),
                "model_slug": meta.get("model_slug") or meta.get("default_model_slug"),
                "text": text,
                "attachments": attachments,
                "sandbox_paths": sandbox_paths,
            }
        )

    return {
        "conv_id": conv.get("conversation_id") or conv.get("id"),
        "title": conv.get("title"),
        "create_time": conv.get("create_time"),
        "update_time": conv.get("update_time"),
        "current_node": current_node,
        "full_chain_nodes": len(full_chain),
        "sliced_nodes": len(sliced_nodes),
        "slice_mode": slice_mode,
        "after_msg_id": after_msg_id,
        "turns": turns,
    }


_USER_DATA_DIR_RE = re.compile(r'--user-data-dir=(?:"([^"]+)"|(\S+))', re.IGNORECASE)


def extract_user_data_dir(cmdline: str) -> str | None:
    """Extract --user-data-dir value from a Chromium/Electron command line if present."""
    m = _USER_DATA_DIR_RE.search(cmdline or "")
    if not m:
        return None
    return (m.group(1) or m.group(2) or "").strip() or None


def resolve_primary_codex_profile() -> dict[str, str | None]:
    """Resolve the primary %APPDATA%\\Codex\\web\\Codex profile dir and installed WindowsApps ChatGPT.exe."""
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    primary_dir = Path(appdata) / "Codex" / "web" / "Codex"
    user_data_dir = str(primary_dir) if primary_dir.is_dir() else None

    installed_exe: str | None = None
    winapps = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WindowsApps"
    try:
        candidates = sorted(
            winapps.glob("OpenAI.Codex_*_x64__2p2nqsd0c76g0/app/ChatGPT.exe"),
            reverse=True,
        )
        for cand in candidates:
            if cand.is_file():
                installed_exe = str(cand)
                break
    except OSError:
        installed_exe = None
    return {"user_data_dir": user_data_dir, "installed_exe": installed_exe}


def inspect_running_chatgpt_processes(procs: list[dict[str, Any]]) -> dict[str, Any]:
    """Inspect top-level ChatGPT.exe processes, profile dirs, dual-instance splits, and active codex exec tasks."""
    main_pids: list[int] = []
    user_data_dirs: list[str] = []
    has_remote_debugging = False
    active_codex_exec: list[dict[str, Any]] = []
    for p in procs:
        if not isinstance(p, dict):
            continue
        name = str(p.get("Name") or "")
        lname = name.lower()
        cmd = str(p.get("CommandLine") or "")
        pid = p.get("ProcessId")
        if lname == "chatgpt.exe" and "--type=" not in cmd:
            if isinstance(pid, int):
                main_pids.append(pid)
            udd = extract_user_data_dir(cmd)
            if udd and udd not in user_data_dirs:
                user_data_dirs.append(udd)
            if "--remote-debugging-port=" in cmd:
                has_remote_debugging = True
        elif lname == "codex.exe":
            is_server = "exec-server" in cmd or "app-server" in cmd
            if not is_server and (" exec " in cmd or cmd.rstrip().endswith(" exec")):
                active_codex_exec.append({"pid": pid, "command": cmd})
    return {
        "main_pids": main_pids,
        "has_dual_instance": len(main_pids) > 1,
        "user_data_dirs": user_data_dirs,
        "has_remote_debugging_flag": has_remote_debugging,
        "active_codex_exec": active_codex_exec,
    }


def _query_win32_chatgpt_processes() -> list[dict[str, Any]]:
    """Query running ChatGPT.exe and codex.exe Win32 processes via pwsh."""
    ps_cmd = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.Name -match '^(ChatGPT|codex)\\.exe$' } | "
        "Select-Object ProcessId, ParentProcessId, Name, CommandLine | ConvertTo-Json -Depth 2"
    )
    res = subprocess.run(["pwsh", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=False, check=False)
    raw_bytes = res.stdout or b""
    decoded = ""
    for enc in ("utf-8", "gbk", "cp936"):
        try:
            decoded = raw_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if not decoded:
        decoded = raw_bytes.decode("utf-8", errors="replace")
    stripped = decoded.strip()
    if not stripped:
        return []
    parsed = json.loads(stripped)
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [x for x in parsed if isinstance(x, dict)]
    return []


def sanitize_markdown_text(text: str) -> str:
    """Replace embedded NUL bytes so harvested Markdown remains plain UTF-8 text."""
    return text.replace("\x00", "\\x00")


def compute_verbatim_digest(text: str) -> tuple[bytes, int, str]:
    """Sanitize NUL bytes, normalize trailing newline, encode UTF-8, and return (raw_bytes, byte_len, sha256)."""
    normalized = sanitize_markdown_text(text).rstrip("\n") + "\n"
    raw = normalized.encode("utf-8")
    return raw, len(raw), sha256_bytes(raw)


def build_provenance_ledger(
    *,
    conv_id: str,
    msg_id: str,
    harvest_method: str,
    prefix_bytes: int,
    prefix_sha256: str,
    downloaded: list[dict[str, Any]],
    out_dir: str,
    project_label: str | None = None,
    thread_label: str | None = None,
    input_bundle: str | None = None,
    dossier: str | None = None,
) -> str:
    """Format the Provenance & Verbatim Integrity Ledger Markdown section."""
    conv_desc = f"`{conv_id}`"
    if project_label or thread_label:
        proj = project_label or "(unspecified project)"
        thr = thread_label or "(unspecified thread)"
        conv_desc = f"Project `{proj}` → `{thr}` (`{conv_id}`)"

    art_lines = "\n".join(
        (
            f"  - `{d['file']}` (`{d['sandbox_path']}`): `{d['bytes']}` B | `sha256={d['sha256']}`"
            if d.get("ok")
            else f"  - `{d['file']}` (`{d['sandbox_path']}`): FAILED (`{d.get('detail')}`)"
        )
        for d in downloaded
    )
    if not art_lines:
        art_lines = "  - (none)"

    extra_lines: list[str] = []
    if input_bundle:
        extra_lines.append(f"- **Input Bundle**: {input_bundle}")
    if dossier:
        extra_lines.append(f"- **Dossier**: {dossier}")
    extra_block = ("\n" + "\n".join(extra_lines)) if extra_lines else ""

    return (
        "\n---\n\n"
        "## Provenance & Verbatim Integrity Ledger\n\n"
        f"- **Conversation / Thread**: {conv_desc}\n"
        f"- **Assistant Message ID**: `{msg_id}` (`询问 ChatGPT · Pro`, `gpt-6-pro`)\n"
        f"- **Harvest Method**: `{harvest_method}`\n"
        f"- **VERBATIM_PREFIX_BYTES**: `{prefix_bytes}`\n"
        f"- **VERBATIM_PREFIX_SHA256**: `{prefix_sha256}`"
        f"{extra_block}\n"
        f"- **Downloaded Artifacts** (`{out_dir}`):\n"
        f"{art_lines}\n"
    )


def write_harvest_markdown(out_md: str | Path, verbatim_text: str, ledger_md: str) -> dict[str, Any]:
    """Write verbatim prefix + ledger and verify readback prefix SHA-256."""
    prefix_raw, prefix_len, prefix_sha = compute_verbatim_digest(verbatim_text)
    safe_ledger = sanitize_markdown_text(ledger_md)
    out_path = Path(out_md)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    full_bytes = prefix_raw + safe_ledger.encode("utf-8")
    out_path.write_bytes(full_bytes)

    readback = out_path.read_bytes()
    actual_sha = sha256_bytes(readback[:prefix_len])
    if actual_sha != prefix_sha:
        raise RuntimeError(f"Prefix SHA mismatch after write: {actual_sha} != {prefix_sha}")
    return {
        "out_md": str(out_path),
        "total_bytes": len(readback),
        "VERBATIM_PREFIX_BYTES": prefix_len,
        "VERBATIM_PREFIX_SHA256": prefix_sha,
        "prefix_verified": True,
    }


def safe_unpack_zip(zip_path: str | Path, unpack_dir: str | Path) -> list[dict[str, Any]]:
    """Extract zip entries into unpack_dir while rejecting path traversal."""
    dest_root = Path(unpack_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            target = (dest_root / info.filename).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise RuntimeError(f"Unsafe zip entry path blocked: {info.filename!r}")
            entries.append({"name": info.filename, "size": info.file_size})
        zf.extractall(dest_root)
    return entries


class CDPClient:
    """Minimal RFC 6455 WebSocket + CDP JSON-RPC client using stdlib only."""

    def __init__(self, ws_url: str, timeout: float = 20.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme != "ws":
            raise ValueError(f"Unsupported WebSocket scheme: {parsed.scheme}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()
        self._next_id = 1

        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        while b"\r\n\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF during WebSocket handshake")
            self._buf.extend(chunk)

        header_end = self._buf.index(b"\r\n\r\n") + 4
        headers_raw = bytes(self._buf[:header_end]).decode("latin-1")
        del self._buf[:header_end]

        if "101" not in headers_raw.splitlines()[0]:
            raise ConnectionError(f"WebSocket handshake failed: {headers_raw}")
        expected_accept = base64.b64encode(
            hashlib.sha1((sec_key + GUID).encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in headers_raw:
            raise ConnectionError("Invalid Sec-WebSocket-Accept in handshake")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "CDPClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("WebSocket closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:
                raise ConnectionError("WebSocket close frame received")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8")

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 20.0) -> dict[str, Any]:
        msg_id = self._next_id
        self._next_id += 1
        body = {"id": msg_id, "method": method, "params": params or {}}
        self._send_frame(0x1, json.dumps(body).encode("utf-8"))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for CDP response to {method}")
            self.sock.settimeout(remaining)
            data = json.loads(self._recv_message())
            if data.get("id") == msg_id:
                if "error" in data:
                    raise RuntimeError(f"CDP error for {method}: {data['error']}")
                return data.get("result", {})

    def evaluate(self, expression: str, await_promise: bool = True, timeout: float = 20.0) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": await_promise},
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {json.dumps(res['exceptionDetails'], ensure_ascii=False)}")
        return res.get("result", {}).get("value")


STATUS_JS = """(() => {
  const isVisible = el => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const firstVisible = sel => Array.from(document.querySelectorAll(sel)).find(isVisible) || null;
  const alerts = Array.from(document.querySelectorAll("[role=alert], [data-testid*=error], [data-testid*=limit]"))
    .filter(isVisible)
    .map(e => e.innerText.trim())
    .filter(Boolean);
  const hasCaptcha = Boolean(
    document.querySelector("iframe[src*='challenges.cloudflare.com'], .cf-turnstile, .g-recaptcha, .h-captcha, [data-testid*=captcha]")
  );
  const authButtons = Array.from(document.querySelectorAll("button, a"))
    .filter(isVisible)
    .map(e => (e.innerText || "").trim())
    .filter(t => /^(登录|注册|Log in|Sign up)$/i.test(t));
  const sidebarMode = firstVisible("[aria-label*=切换模式]")?.innerText?.trim() || null;
  const tabText = firstVisible("[role=tab][aria-selected=true], [role=radio][aria-checked=true]")?.innerText?.trim() || null;
  const tabMode = tabText === "聊天" ? "ChatGPT" : (tabText === "工作" ? "Codex" : null);
  const model = firstVisible('button[aria-label="选择 ChatGPT 模型"]')?.innerText?.trim() || null;
  const mode = ((sidebarMode === null || sidebarMode === "Codex") && model) ? "ChatGPT" : (sidebarMode || tabMode);
  return {
    url: location.href,
    title: document.title,
    mode,
    sidebarMode,
    model,
    hasStop: Boolean(firstVisible("[data-testid=stop-button], button[aria-label*=停止]")),
    alerts,
    hasCaptcha,
    authWall: authButtons.length > 0,
    authButtons
  };
})()"""


def fetch_conversation_raw(ws_auth: str, conv_id: str, timeout: float = 180.0) -> dict[str, Any]:
    """Fetch complete /backend-api/conversation/<conv_id> JSON via auth webview or MXC main_target."""
    cid_js = json.dumps(conv_id)
    js = f"""(async () => {{
      try {{
        if (location.protocol === "app:") {{
          {MXC_REQUEST_HELPER_JS}
          const {{ Request }} = await __resolveMxcRequest();
          const conv = await Request.safeGet("/conversation/{{conversation_id}}", {{
            parameters: {{ path: {{ conversation_id: {cid_js} }} }}
          }});
          return {{ok: true, conv}};
        }}
        const s = await fetch("/api/auth/session", {{credentials:"include"}}).then(r=>r.json());
        if (!s || !s.accessToken) return {{ok: false, error: "missing_access_token"}};
        const resp = await fetch("/backend-api/conversation/" + encodeURIComponent({cid_js}), {{
          headers: {{Authorization: "Bearer " + s.accessToken}}, credentials: "include"
        }});
        if (!resp.ok) return {{ok: false, status: resp.status, error: await resp.text()}};
        const conv = await resp.json();
        return {{ok: true, conv}};
      }} catch (err) {{
        return {{ok: false, status: err?.status || null, error: String(err)}};
      }}
    }})()"""
    with CDPClient(ws_auth, timeout=timeout) as ca:
        ca.call("Runtime.enable")
        data = ca.evaluate(js, await_promise=True, timeout=timeout)
    if not isinstance(data, dict) or not data.get("ok") or not isinstance(data.get("conv"), dict):
        raise RuntimeError(f"Conversation fetch failed: {data}")
    return data["conv"]


def _probe_mxc_request_ready(ws_main: str) -> bool:
    """Return True if MXC main_target has loaded the Rspack Request.safeGet module."""
    try:
        with CDPClient(ws_main, timeout=10.0) as cm:
            cm.call("Runtime.enable")
            ok = cm.evaluate(
                f"""(async () => {{
                  try {{
                    {MXC_REQUEST_HELPER_JS}
                    await __resolveMxcRequest();
                    return true;
                  }} catch (_e) {{
                    return false;
                  }}
                }})()""",
                await_promise=True,
                timeout=10.0,
            )
            return bool(ok)
    except Exception:
        return False


def ensure_auth_target(
    port: int,
    main_target_id: str | None = None,
    auth_target_id: str | None = None,
    bootstrap_label: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Resolve (main_target, api_target), supporting both legacy auth webviews and 26.1111+ MXC main_target."""
    base = f"http://127.0.0.1:{port}"
    targets = http_json(f"{base}/json/list")
    main_t = select_main_target(targets, main_target_id)
    dom = read_main_status(main_t["webSocketDebuggerUrl"])
    assert_clean_gate(dom)
    try:
        auth_t = select_auth_target(targets, auth_target_id)
        return main_t, auth_t
    except RuntimeError:
        if auth_target_id:
            raise

    if str(main_t.get("url") or "").startswith("app://-/index.html") and _probe_mxc_request_ready(
        main_t["webSocketDebuggerUrl"]
    ):
        return main_t, main_t

    with CDPClient(main_t["webSocketDebuggerUrl"], timeout=20.0) as cm:
        cm.call("Runtime.enable")
        pos = cm.evaluate(
            f"""(() => {{
              const labels = {json.dumps([x for x in (bootstrap_label, "资料空间", "Space") if x])};
              const els = Array.from(document.querySelectorAll("button, a, div, span"));
              for (const lbl of labels) {{
                const hit = els.find(e => {{
                  const r = e.getBoundingClientRect();
                  const t = (e.innerText || "").trim();
                  return e.children.length === 0 && r.width > 0 && r.x < 280 && (t === lbl || t.includes(lbl));
                }});
                if (hit) {{
                  const r = hit.getBoundingClientRect();
                  return [r.x + r.width / 2, r.y + r.height / 2];
                }}
              }}
              return null;
            }})()""",
            await_promise=False,
        )
        if pos:
            _cdp_click_xy(cm, pos[0], pos[1], clicks=1)
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                time.sleep(1.0)
                targets = http_json(f"{base}/json/list")
                main_t = select_main_target(targets, main_target_id)
                try:
                    auth_t = select_auth_target(targets, auth_target_id)
                    dom_after = read_main_status(main_t["webSocketDebuggerUrl"])
                    assert_clean_gate(dom_after)
                    return main_t, auth_t
                except RuntimeError:
                    if str(main_t.get("url") or "").startswith("app://-/index.html") and _probe_mxc_request_ready(
                        main_t["webSocketDebuggerUrl"]
                    ):
                        dom_after = read_main_status(main_t["webSocketDebuggerUrl"])
                        assert_clean_gate(dom_after)
                        return main_t, main_t
                    continue

    targets = http_json(f"{base}/json/list")
    main_t = select_main_target(targets, main_target_id)
    dom_after = read_main_status(main_t["webSocketDebuggerUrl"])
    assert_clean_gate(dom_after)
    api_t, _ = select_api_target(targets, main_t, auth_target_id)
    return main_t, api_t


def fetch_latest_assistant(
    ws_auth: str, conv_id: str, min_chars: int = 200, timeout: float = 120.0
) -> dict[str, Any]:
    """Query /backend-api/conversation/<conv_id> through auth webview or MXC main_target."""
    cid_js = json.dumps(conv_id)
    js = f"""(async () => {{
      try {{
        let conv;
        if (location.protocol === "app:") {{
          {MXC_REQUEST_HELPER_JS}
          const {{ Request }} = await __resolveMxcRequest();
          conv = await Request.safeGet("/conversation/{{conversation_id}}", {{
            parameters: {{ path: {{ conversation_id: {cid_js} }} }}
          }});
        }} else {{
          const s = await fetch("/api/auth/session", {{credentials:"include"}}).then(r=>r.json());
          if (!s || !s.accessToken) return {{ok: false, error: "missing_access_token"}};
          const resp = await fetch("/backend-api/conversation/" + encodeURIComponent({cid_js}), {{
            headers: {{Authorization: "Bearer " + s.accessToken}}, credentials: "include"
          }});
          if (!resp.ok) return {{ok: false, status: resp.status, error: await resp.text()}};
          conv = await resp.json();
        }}
        let nodeId = conv.current_node;
        const headMsg = (nodeId && conv.mapping && conv.mapping[nodeId] && conv.mapping[nodeId].message) || null;
        const headRecip = headMsg?.recipient || "all";
        const serverTurnComplete = Boolean(
          headMsg
          && headMsg.author?.role === "assistant"
          && headRecip === "all"
          && headMsg.status === "finished_successfully"
          && headMsg.end_turn === true
        );
        const visited = new Set();
        const gizmoId = conv.gizmo_id || conv.conversation_template_id || null;
        while (nodeId && conv.mapping && conv.mapping[nodeId] && !visited.has(nodeId)) {{
          visited.add(nodeId);
          const node = conv.mapping[nodeId];
          const m = node.message;
          const recip = m?.recipient || "all";
          if (
            m
            && m.author?.role === "assistant"
            && recip === "all"
            && m.end_turn !== false
            && m.content?.content_type === "text"
          ) {{
            const parts = m.content.parts || [];
            const txt = parts.filter(p => typeof p === "string").join("\\n");
            if (txt.trim().length >= {int(min_chars)}) {{
              return {{
                ok: true,
                title: conv.title || null,
                gizmo_id: gizmoId,
                current_node: conv.current_node,
                server_turn_complete: serverTurnComplete,
                head_state: headMsg ? {{
                  role: headMsg.author?.role || null,
                  recipient: headRecip,
                  status: headMsg.status || null,
                  end_turn: headMsg.end_turn ?? null
                }} : null,
                latest: {{
                  id: m.id,
                  create_time: m.create_time,
                  char_len: txt.length,
                  parts
                }}
              }};
            }}
          }}
          nodeId = node.parent;
        }}
        return {{
          ok: true,
          title: conv.title || null,
          gizmo_id: gizmoId,
          current_node: conv.current_node,
          server_turn_complete: serverTurnComplete,
          head_state: headMsg ? {{
            role: headMsg.author?.role || null,
            recipient: headRecip,
            status: headMsg.status || null,
            end_turn: headMsg.end_turn ?? null
          }} : null,
          latest: null
        }};
      }} catch (err) {{
        return {{ok: false, status: err?.status || null, error: String(err)}};
      }}
    }})()"""
    with CDPClient(ws_auth, timeout=timeout) as ca:
        ca.call("Runtime.enable")
        data = ca.evaluate(js, await_promise=True, timeout=timeout)
    if not isinstance(data, dict) or not data.get("ok"):
        raise RuntimeError(f"Conversation fetch failed: {data}")
    return data


def read_main_status(ws_main: str) -> dict[str, Any]:
    """Read DOM status from the main ChatGPT.exe page target."""
    with CDPClient(ws_main, timeout=20.0) as cm:
        cm.call("Runtime.enable")
        st = cm.evaluate(STATUS_JS, await_promise=False, timeout=20.0)
    if not isinstance(st, dict):
        raise RuntimeError(f"Unexpected status payload: {st}")
    return st


def assert_clean_gate(st: dict[str, Any], *, require_idle_pro: bool = False, expect_title: str | None = None) -> None:
    """Enforce hard auth/CAPTCHA/alert and optional idle Pro state checks."""
    if st.get("hasCaptcha") or st.get("authWall"):
        raise RuntimeError(f"Login wall or CAPTCHA/Turnstile detected (stop & report to user): {st}")
    if st.get("alerts"):
        raise RuntimeError(f"Visible error/limit alerts detected: {st['alerts']}")
    if require_idle_pro:
        if expect_title and st.get("title") != expect_title:
            raise RuntimeError(f"Title mismatch: expected {expect_title!r}, got {st.get('title')!r}")
        if st.get("mode") != "ChatGPT":
            raise RuntimeError(f"Expected mode 'ChatGPT', got {st.get('mode')!r}")
        if st.get("model") not in ("Pro", "6 Pro"):
            raise RuntimeError(f"Expected model 'Pro' or '6 Pro', got {st.get('model')!r}")
        if st.get("hasStop"):
            raise RuntimeError("Thread is currently generating (hasStop=True); wait before submitting")


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    base = f"http://127.0.0.1:{args.port}"
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "status",
            "endpoints": [f"{base}/json/version", f"{base}/json/list"],
            "main_target_id": args.main_target_id,
            "auth_target_id": args.auth_target_id,
        }
    version = http_json(f"{base}/json/version")
    targets = http_json(f"{base}/json/list")
    main_t = select_main_target(targets, args.main_target_id)
    auth_info: dict[str, Any]
    try:
        auth_t = select_auth_target(targets, args.auth_target_id)
        auth_info = {"id": auth_t.get("id"), "url": auth_t.get("url"), "transport": "auth_webview"}
    except RuntimeError as exc:
        if not args.auth_target_id and str(main_t.get("url") or "").startswith("app://-/index.html"):
            auth_info = {
                "id": main_t.get("id"),
                "url": main_t.get("url"),
                "transport": "mxc_main_target",
                "mxc_request_ready": _probe_mxc_request_ready(main_t["webSocketDebuggerUrl"]),
            }
        else:
            auth_info = {"error": str(exc)}
    dom_status = read_main_status(main_t["webSocketDebuggerUrl"])
    return {
        "ok": True,
        "port": args.port,
        "version": version,
        "main_target": {"id": main_t.get("id"), "url": main_t.get("url")},
        "auth_target": auth_info,
        "dom": dom_status,
    }


def _spawn_detached_process(cmd: list[str]) -> tuple[int, str]:
    """Spawn ChatGPT.exe detached via WMI Win32_Process.Create on Windows so parent restarts never kill it."""
    if os.name == "nt":
        exe_candidate = cmd[0]
        if not Path(exe_candidate).is_file():
            resolved = shutil.which(exe_candidate)
            if resolved:
                exe_candidate = resolved
        cmdline = subprocess.list2cmdline([exe_candidate, *cmd[1:]])
        ps_script = (
            "$c = [Console]::In.ReadToEnd().Trim(); "
            "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $c }; "
            "if ($r.ReturnValue -ne 0) { "
            "  $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('cmd.exe /c start \"\" ' + $c) } "
            "}; "
            "@{ ReturnValue = $r.ReturnValue; ProcessId = $r.ProcessId } | ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["pwsh", "-NoProfile", "-Command", ps_script],
                input=cmdline.encode("utf-8"),
                capture_output=True,
                timeout=15.0,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                data = json.loads(res.stdout.decode("utf-8", errors="replace").strip())
                if isinstance(data, dict) and data.get("ReturnValue") == 0 and data.get("ProcessId"):
                    return int(data["ProcessId"]), "wmi_win32_process_create"
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)
    return proc.pid, "subprocess_popen"


def _build_launch_command(args: argparse.Namespace) -> list[str]:
    exe = args.exe
    user_data_dir = getattr(args, "user_data_dir", None)
    allow_all_origins = bool(getattr(args, "allow_all_origins", False))
    if getattr(args, "use_primary_profile", False):
        prof = resolve_primary_codex_profile()
        if exe == DEFAULT_EXE and prof.get("installed_exe"):
            exe = str(prof["installed_exe"])
        if not user_data_dir and prof.get("user_data_dir"):
            user_data_dir = str(prof["user_data_dir"])
        allow_all_origins = True

    cmd = [exe, f"--remote-debugging-port={args.port}"]
    if allow_all_origins:
        cmd.append("--remote-allow-origins=*")
    if user_data_dir:
        cmd.append(f"--user-data-dir={user_data_dir}")
    return cmd


def cmd_launch(args: argparse.Namespace) -> dict[str, Any]:
    cmd = _build_launch_command(args)
    version_url = f"http://127.0.0.1:{args.port}/json/version"
    restart_if_no_cdp = bool(getattr(args, "restart_if_no_cdp", False))
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "launch",
            "command": cmd,
            "version_url": version_url,
            "restart_if_no_cdp": restart_if_no_cdp,
        }

    proc_info = inspect_running_chatgpt_processes(_query_win32_chatgpt_processes()) if restart_if_no_cdp else None
    has_dual = bool(proc_info and proc_info.get("has_dual_instance"))
    if not has_dual:
        try:
            existing = http_json(version_url, timeout=1.5)
            return {"ok": True, "already_running": True, "command": cmd, "version": existing}
        except (urllib.error.URLError, OSError, TimeoutError):
            pass

    restarted_pids: list[int] = []
    if restart_if_no_cdp and proc_info is not None:
        if proc_info["active_codex_exec"]:
            raise RuntimeError(
                f"Refusing to restart ChatGPT.exe while active codex exec tasks are running: {proc_info['active_codex_exec']}"
            )
        for pid in proc_info["main_pids"]:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False)
            restarted_pids.append(pid)
        if restarted_pids:
            time.sleep(2.0)

    pid, launch_method = _spawn_detached_process(cmd)
    deadline = time.monotonic() + args.wait_sec
    last_err = "timeout"
    while time.monotonic() < deadline:
        try:
            ver = http_json(version_url, timeout=2.0)
            return {
                "ok": True,
                "already_running": False,
                "pid": pid,
                "launch_method": launch_method,
                "restarted_pids": restarted_pids,
                "command": cmd,
                "version": ver,
            }
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_err = str(exc)
            time.sleep(0.5)
    raise RuntimeError(f"CDP {version_url} did not become ready within {args.wait_sec}s: {last_err}")


def _load_prompt(args: argparse.Namespace) -> str:
    if args.prompt_file:
        return Path(args.prompt_file).read_text(encoding="utf-8")
    return args.prompt or ""


def _select_file_input_node_id(c: CDPClient, root_id: int) -> int:
    """Pick the generic multi-file composer <input type='file'> inside the visible form, avoiding kept-alive hidden tabs."""
    res = c.call("DOM.querySelectorAll", {"nodeId": root_id, "selector": "input[type=file]"})
    node_ids = res.get("nodeIds") or []
    if not node_ids:
        raise RuntimeError("No input[type=file] found on main ChatGPT page")
    vis_flags = c.evaluate(
        """(() => {
          const isVis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
          const visForm = Array.from(document.querySelectorAll("form")).find(isVis) || null;
          return Array.from(document.querySelectorAll("input[type=file]")).map(el => ({
            inVisForm: !!(visForm && visForm.contains(el)),
            parentVis: !!(el.parentElement && isVis(el.parentElement))
          }));
        })()""",
        await_promise=False,
    )
    if not isinstance(vis_flags, list):
        vis_flags = []
    best_id = node_ids[0]
    best_score = -1
    for idx, nid in enumerate(node_ids):
        attrs_raw = (c.call("DOM.getAttributes", {"nodeId": nid}).get("attributes")) or []
        attrs = {attrs_raw[i].lower(): attrs_raw[i + 1] for i in range(0, len(attrs_raw) - 1, 2)}
        has_multiple = "multiple" in attrs
        accept = (attrs.get("accept") or "").strip().lower()
        aria = (attrs.get("aria-label") or "").strip()
        media_only = bool(accept) and all(tok.strip().startswith(("image/", "video/")) for tok in accept.split(",") if tok.strip())
        vf = vis_flags[idx] if idx < len(vis_flags) and isinstance(vis_flags[idx], dict) else {}
        in_vis_form = bool(vf.get("inVisForm"))
        parent_vis = bool(vf.get("parentVis"))
        score = (
            (32 if in_vis_form else 0)
            + (16 if parent_vis else 0)
            + (8 if aria in {"附加文件", "Attach files"} else 0)
            + (4 if has_multiple else 0)
            + (8 if not media_only else 0)
        )
        if score >= best_score:
            best_score = score
            best_id = nid
    return best_id


def cmd_submit(args: argparse.Namespace) -> dict[str, Any]:
    prompt_text = _load_prompt(args)
    files = [str(Path(f).resolve()) for f in (args.file or [])]
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "submit",
            "port": args.port,
            "expect_title": args.expect_title,
            "files": files,
            "prompt_chars": len(prompt_text),
            "prompt_sha256": sha256_bytes(prompt_text.encode("utf-8")),
        }

    for f in files:
        if not Path(f).is_file():
            raise RuntimeError(f"Attachment file does not exist: {f}")
    if len(prompt_text) < args.min_prompt_len:
        raise RuntimeError(f"Prompt length {len(prompt_text)} < --min-prompt-len {args.min_prompt_len}")

    targets = http_json(f"http://127.0.0.1:{args.port}/json/list")
    main_t = select_main_target(targets, args.main_target_id)
    with CDPClient(main_t["webSocketDebuggerUrl"], timeout=30.0) as c:
        c.call("Page.enable")
        c.call("DOM.enable")
        c.call("Runtime.enable")

        st = c.evaluate(STATUS_JS, await_promise=False)
        assert_clean_gate(st, require_idle_pro=True, expect_title=args.expect_title)

        reporter = ProgressReporter(
            "submit",
            total=len(files) + 2,
            progress_file=getattr(args, "progress_file", None),
            enabled=not getattr(args, "quiet", False),
        )
        step_idx = 0
        if files:
            reporter.emit(0, detail=f"attaching {len(files)} file(s)", force=True)
            doc = c.call("DOM.getDocument", {"depth": -1})
            file_node_id = _select_file_input_node_id(c, doc["root"]["nodeId"])
            c.call("DOM.setFileInputFiles", {"nodeId": file_node_id, "files": files})

            names_js = json.dumps([
                {"name": Path(f).name, "stem": Path(f).stem, "ext": Path(f).suffix}
                for f in files
            ])
            deadline = time.monotonic() + args.upload_timeout_sec
            att: dict[str, Any] = {}
            while time.monotonic() < deadline:
                time.sleep(1.0)
                att = c.evaluate(
                    f"""(() => {{
                      const specs = {names_js};
                      const isVis = e => {{ const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }};
                      const form = Array.from(document.querySelectorAll("form")).find(isVis) || document.body;
                      const removeList = Array.from(form.querySelectorAll("button")).filter(b => /移除|删除|Remove/i.test(b.getAttribute("aria-label")||""));
                      const hay = (form.innerText || "") + "\\n" + removeList.map(b => b.getAttribute("aria-label") || "").join("\\n");
                      const esc = s => s.replace(/[.*+?^${{}}()|[\\]\\\\]/g, "\\\\$&");
                      const missing = specs.filter(sp => {{
                        if (hay.includes(sp.name)) return false;
                        const re = new RegExp(esc(sp.stem) + "(?:\\\\(\\\\d+\\\\))?" + esc(sp.ext));
                        return !re.test(hay);
                      }}).map(sp => sp.name);
                      const spinners = form.querySelectorAll("[role=progressbar], .animate-spin, [aria-label*=上传中], [aria-label*=正在上传]").length;
                      const removeBtns = removeList.length;
                      return {{missing, spinners, removeBtns}};
                    }})()""",
                    await_promise=False,
                )
                ready = len(files) - len(att.get("missing") or [])
                reporter.emit(
                    ready,
                    detail=f"upload ready={ready}/{len(files)} spinners={att.get('spinners', 0)}",
                )
                if not att["missing"] and att["spinners"] == 0 and att["removeBtns"] >= len(files):
                    step_idx = len(files)
                    reporter.emit(step_idx, detail="attachments ready", force=True)
                    break
            else:
                raise RuntimeError(f"File upload timed out after {args.upload_timeout_sec}s: {att}")

        reporter.emit(step_idx, detail="inserting prompt", force=True)

        focused = c.evaluate(
            """(() => {
              const isVis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
              const pm = Array.from(document.querySelectorAll(".ProseMirror[contenteditable=true]")).find(isVis) || Array.from(document.querySelectorAll("[contenteditable=true]")).find(isVis) || null;
              if (!pm) return false;
              pm.focus();
              return true;
            })()""",
            await_promise=False,
        )
        if not focused:
            raise RuntimeError("Could not focus .ProseMirror composer")

        c.call("Input.insertText", {"text": prompt_text})
        time.sleep(1.0)

        pre_send = c.evaluate(
            """(() => {
              const isVis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
              const pm = Array.from(document.querySelectorAll(".ProseMirror[contenteditable=true]")).find(isVis) || Array.from(document.querySelectorAll("[contenteditable=true]")).find(isVis) || null;
              const sendBtn = Array.from(document.querySelectorAll("button[data-testid=send-button], button[aria-label=发送]")).find(isVis) || null;
              const r = sendBtn ? sendBtn.getBoundingClientRect() : null;
              return {
                promptLen: pm ? pm.innerText.length : 0,
                sendFound: !!sendBtn,
                sendDisabled: sendBtn ? (!!sendBtn.disabled || sendBtn.getAttribute("aria-disabled")==="true") : null,
                sendRect: r ? [r.x, r.y, r.width, r.height] : null
              };
            })()""",
            await_promise=False,
        )
        if not pre_send["sendFound"] or pre_send["sendDisabled"] or pre_send["promptLen"] < args.min_prompt_len:
            raise RuntimeError(f"Composer or Send button not ready: {pre_send}")

        sr = pre_send["sendRect"]
        x, y = sr[0] + sr[2] / 2, sr[1] + sr[3] / 2
        for ev, clicks in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 1)]:
            payload: dict[str, Any] = {"type": ev, "x": x, "y": y, "button": "left"}
            if clicks:
                payload["clickCount"] = clicks
            c.call("Input.dispatchMouseEvent", payload)
            time.sleep(0.05)

        reporter.emit(len(files) + 1, detail="clicked Send, waiting post-send confirmation", force=True)
        time.sleep(4.0)
        post = c.evaluate(STATUS_JS, await_promise=False)
        assert_clean_gate(post)
        reporter.emit(len(files) + 2, detail=f"submitted (hasStop={post.get('hasStop')})", force=True)
        return {
            "ok": True,
            "action": "submit",
            "title": post.get("title"),
            "files": files,
            "prompt_chars": len(prompt_text),
            "hasStop": post.get("hasStop"),
        }


def cmd_poll(args: argparse.Namespace) -> dict[str, Any]:
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "poll",
            "port": args.port,
            "conv_id": args.conv_id,
            "after_msg_id": args.after_msg_id,
        }
    targets = http_json(f"http://127.0.0.1:{args.port}/json/list")
    main_t = select_main_target(targets, args.main_target_id)
    api_t, transport = select_api_target(targets, main_t, args.auth_target_id)

    dom = read_main_status(main_t["webSocketDebuggerUrl"])
    assert_clean_gate(dom)
    conv = fetch_latest_assistant(api_t["webSocketDebuggerUrl"], args.conv_id, min_chars=args.min_chars)
    latest = conv.get("latest")
    latest_summary = None
    is_new = False
    if latest:
        is_new = (latest["id"] != args.after_msg_id) if args.after_msg_id else True
        latest_summary = {
            "id": latest["id"],
            "create_time": latest.get("create_time"),
            "char_len": latest.get("char_len"),
            "is_new": is_new,
        }
    on_target_thread = bool(conv.get("title") and dom.get("title") == conv.get("title"))
    return {
        "ok": True,
        "action": "poll",
        "transport": transport,
        "conv_id": args.conv_id,
        "conv_title": conv.get("title"),
        "title": dom.get("title"),
        "on_target_thread": on_target_thread,
        "hasStop": dom.get("hasStop"),
        "server_turn_complete": conv.get("server_turn_complete"),
        "head_state": conv.get("head_state"),
        "latest": latest_summary,
    }


def _read_clipboard_text() -> tuple[bool, str]:
    """Best-effort read of current Windows clipboard plain text."""
    try:
        res = subprocess.run(
            [
                "pwsh",
                "-NoProfile",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-Clipboard -Raw",
            ],
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""
    if res.returncode != 0:
        return False, ""
    text = (res.stdout or b"").decode("utf-8", errors="replace")
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    return True, text


def _restore_clipboard_text(saved_text: str) -> None:
    """Best-effort restore of previous Windows clipboard plain text."""
    cmd = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "$v = [Console]::In.ReadToEnd(); "
        "if ($v.Length -gt 0) { Set-Clipboard -Value $v } else { Set-Clipboard -Value $null }"
    )
    try:
        subprocess.run(
            ["pwsh", "-NoProfile", "-Command", cmd],
            input=saved_text.encode("utf-8"),
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _normalize_overlap_line(line: str) -> str:
    cleaned = re.sub(r"^[#>*_`~\-\s]+", "", line.strip())
    cleaned = re.sub(r"[*_`~]+", "", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _is_clipboard_verified_against_api(
    clip_md: str | None,
    api_md: str,
    *,
    min_chars: int = 200,
) -> bool:
    """Verify clipboard Markdown matches api_md content (never length-proximity alone)."""
    if not clip_md or not api_md:
        return False
    required_len = max(1, int(min_chars))
    clip_stripped = clip_md.strip()
    api_stripped = api_md.strip()
    if len(clip_md) < required_len or len(clip_stripped) < required_len or not api_stripped:
        return False

    clip_head = clip_stripped[:40]
    if len(clip_head) >= min(20, required_len) and clip_head in api_md:
        return True

    clip_lines = [_normalize_overlap_line(ln) for ln in clip_stripped.splitlines()]
    clip_lines = [ln for ln in clip_lines if ln]
    api_lines = [_normalize_overlap_line(ln) for ln in api_stripped.splitlines()]
    api_lines = [ln for ln in api_lines if ln]
    if not clip_lines or not api_lines:
        return False

    if clip_lines[0] != api_lines[0] or len(clip_lines[0]) < 8:
        return False
    if len(clip_lines[0]) >= 24 or len(clip_lines) == 1:
        return True

    norm_api_all = _normalize_overlap_line(api_stripped)
    second_line = clip_lines[1]
    return len(second_line) >= 8 and second_line[:40] in norm_api_all


def _main_target_shows_conversation(
    main_t: dict[str, Any],
    conv_id: str,
    expected_title: str | None = None,
) -> bool:
    """Return True iff main_target points to /c/{conv_id} or (in MXC app:// mode) matches expected_title."""
    if not conv_id:
        return False
    expected_marker = f"/c/{conv_id}"
    target_url = str(main_t.get("url") or "")
    if expected_marker in target_url:
        return True
    if "/c/" in target_url:
        return False
    ws_main = main_t.get("webSocketDebuggerUrl")
    if not ws_main:
        return False
    try:
        dom = read_main_status(ws_main)
    except Exception:
        return False
    live_url = str(dom.get("url") or "")
    if expected_marker in live_url:
        return True
    if "/c/" in live_url:
        return False
    if expected_title and live_url.startswith("app://-/index.html"):
        return dom.get("mode") == "ChatGPT" and dom.get("title") == expected_title
    return False


def _copy_via_ui_button(ws_main: str) -> str | None:
    with CDPClient(ws_main, timeout=20.0) as cm:
        cm.call("Runtime.enable")
        scroll_btn = cm.evaluate(
            """(() => {
              const b = Array.from(document.querySelectorAll('button[aria-label="滚动到底部"], button[aria-label="Scroll to bottom"]'))
                .find(e => e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().height > 0);
              if (!b) return null;
              const r = b.getBoundingClientRect();
              return [r.x + r.width / 2, r.y + r.height / 2];
            })()""",
            await_promise=False,
        )
        if isinstance(scroll_btn, list) and len(scroll_btn) == 2:
            _cdp_click_xy(cm, scroll_btn[0], scroll_btn[1], clicks=1)
            time.sleep(0.5)

        btn = cm.evaluate(
            """(() => {
              const btns = Array.from(document.querySelectorAll("button")).filter(b => {
                const a = b.getAttribute("aria-label") || "";
                const r = b.getBoundingClientRect();
                return (r.width > 0 || r.height > 0) && (a === "复制" || a === "Copy" || b.getAttribute("data-testid") === "copy-turn-action-button");
              });
              if (!btns.length) return null;
              const b = btns[btns.length - 1];
              b.scrollIntoView({block: "center"});
              const r = b.getBoundingClientRect();
              return {rect: [r.x, r.y, r.width, r.height], aria: b.getAttribute("aria-label")};
            })()""",
            await_promise=False,
        )
        if not btn:
            return None
        had_saved_clip, saved_clip = _read_clipboard_text()
        try:
            rc = btn["rect"]
            x, y = rc[0] + rc[2] / 2, rc[1] + rc[3] / 2
            for ev, clicks in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 1)]:
                payload: dict[str, Any] = {"type": ev, "x": x, "y": y, "button": "left"}
                if clicks:
                    payload["clickCount"] = clicks
                cm.call("Input.dispatchMouseEvent", payload)
                time.sleep(0.05)
            time.sleep(1.0)
            ok_after, copied_text = _read_clipboard_text()
            if ok_after and copied_text:
                return copied_text.replace("\r\n", "\n")
            return None
        finally:
            if had_saved_clip:
                _restore_clipboard_text(saved_clip)


def _download_url_bytes(url: str, headers: dict[str, str] | None = None, timeout: float = 120.0) -> bytes:
    """Download pre-signed sandbox download_url bytes directly in Python."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


_SANDBOX_ROOT_PARTS = frozenset(
    {"", "/", "mnt", "data", "workspace", "scratch", "tmp", "home", "sandbox"}
)


def _split_filename_stem_ext(filename: str) -> tuple[str, str]:
    lower = filename.lower()
    for compound_ext in (".tar.gz", ".tar.xz", ".tar.bz2"):
        if lower.endswith(compound_ext) and len(filename) > len(compound_ext):
            cut = len(filename) - len(compound_ext)
            return filename[:cut], filename[cut:]
    p = PurePosixPath(filename)
    if p.suffix and p.stem:
        return p.stem, p.suffix
    return filename, ""


def _sandbox_parent_slug(sp: str) -> str:
    posix = PurePosixPath(sp.replace("\\", "/"))
    raw_parts = [pt for pt in posix.parent.parts if pt not in ("", "/")]
    meaningful = [pt for pt in raw_parts if pt.lower() not in _SANDBOX_ROOT_PARTS]
    chosen = meaningful[-2:] if meaningful else raw_parts[-1:]
    cleaned = [
        re.sub(r"[^A-Za-z0-9\u4e00-\u9fff._-]+", "-", seg).strip(".-_")
        for seg in chosen
    ]
    cleaned = [seg for seg in cleaned if seg]
    return "-".join(cleaned)[:48].strip(".-_")


def _disambiguate_sandbox_filenames(sandbox_paths: list[str]) -> list[str]:
    """Assign unique output filenames per batch while keeping non-colliding basenames unchanged."""
    raw_names = [
        PurePosixPath(sp.replace("\\", "/")).name or Path(sp).name or f"artifact_{i}"
        for i, sp in enumerate(sandbox_paths, start=1)
    ]
    distinct_by_lower: dict[str, set[str]] = {}
    for sp, fn in zip(sandbox_paths, raw_names):
        distinct_by_lower.setdefault(fn.lower(), set()).add(sp)
    colliding_lowers = {low for low, sps in distinct_by_lower.items() if len(sps) > 1}

    assigned_by_lower: dict[str, str] = {}
    resolved: list[str] = []
    for sp, base_fn in zip(sandbox_paths, raw_names):
        low = base_fn.lower()
        if low not in colliding_lowers and (
            low not in assigned_by_lower or assigned_by_lower[low] == sp
        ):
            assigned_by_lower[low] = sp
            resolved.append(base_fn)
            continue

        stem, ext = _split_filename_stem_ext(base_fn)
        slug = _sandbox_parent_slug(sp)
        preferred_stem = f"{stem}__{slug}" if slug else stem
        candidate = f"{preferred_stem}{ext}"
        cand_low = candidate.lower()
        suffix_idx = 2
        while cand_low in assigned_by_lower and assigned_by_lower[cand_low] != sp:
            candidate = f"{preferred_stem}_{suffix_idx}{ext}"
            cand_low = candidate.lower()
            suffix_idx += 1
        assigned_by_lower[cand_low] = sp
        resolved.append(candidate)
    return resolved


def _download_sandbox_files(
    ws_auth: str,
    conv_id: str,
    msg_id: str,
    sandbox_paths: list[str],
    out_dir: Path,
    reporter: ProgressReporter | None = None,
    base_done: int = 0,
    gizmo_id: str | None = None,
) -> list[dict[str, Any]]:
    downloaded: list[dict[str, Any]] = []
    out_dir.mkdir(parents=True, exist_ok=True)
    cid_js = json.dumps(conv_id)
    mid_js = json.dumps(msg_id)
    gid_js = json.dumps(gizmo_id or "")
    target_filenames = _disambiguate_sandbox_filenames(sandbox_paths)
    with CDPClient(ws_auth, timeout=120.0) as ca:
        ca.call("Runtime.enable")
        for idx, (sp, fn) in enumerate(zip(sandbox_paths, target_filenames), start=1):
            if reporter:
                reporter.emit(base_done + idx - 1, detail=f"downloading {fn}", force=True)
            out_path = out_dir / fn
            qs = urllib.parse.urlencode({"message_id": msg_id, "sandbox_path": sp})
            sp_js = json.dumps(sp)
            try:
                dl = ca.evaluate(
                    f"""(async () => {{
                  try {{
                    if (location.protocol === "app:") {{
                      {MXC_REQUEST_HELPER_JS}
                      const {{ Request }} = await __resolveMxcRequest();
                      let gid = {gid_js};
                      if (!gid) {{
                        try {{
                          const cMeta = await Request.safeGet("/conversation/{{conversation_id}}", {{
                            parameters: {{ path: {{ conversation_id: {cid_js} }} }}
                          }});
                          gid = cMeta?.gizmo_id || cMeta?.conversation_template_id || "";
                        }} catch (_e) {{}}
                      }}
                      const addHdr = (gid && gid.startsWith("g-p-")) ? {{"chatgpt-project-id": gid}} : void 0;
                      const meta = await Request.safeGet("/conversation/{{conversation_id}}/interpreter/download", {{
                        additionalHeaders: addHdr,
                        parameters: {{
                          path: {{ conversation_id: {cid_js} }},
                          query: {{ download_intent: true, message_id: {mid_js}, sandbox_path: {sp_js} }}
                        }}
                      }});
                      if (!meta || !meta.download_url) return {{ok: false, error: "missing_download_url", meta}};
                      if (String(meta.download_url).includes("/executor/file")) {{
                        const fResp = await Request.getResponse("/conversation/{{conversation_id}}/executor/file", {{
                          parameters: {{
                            path: {{ conversation_id: {cid_js} }},
                            query: {{ message_id: {mid_js}, sandbox_path: {sp_js} }}
                          }},
                          retry: "never"
                        }});
                        if (!fResp.ok) return {{ok: false, status: fResp.status, url: meta.download_url}};
                        const buf = await fResp.arrayBuffer();
                        const bytes = new Uint8Array(buf);
                        let bin = "";
                        const chunk = 0x8000;
                        for (let i = 0; i < bytes.length; i += chunk) {{
                          bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
                        }}
                        return {{ok: true, b64: btoa(bin), file_name: meta.file_name || null, size: bytes.length}};
                      }}
                      return {{
                        ok: true,
                        download_url: meta.download_url,
                        request_headers: meta.request_headers || null,
                        file_name: meta.file_name || null
                      }};
                    }}
                    const s = await fetch("/api/auth/session", {{credentials:"include"}}).then(r=>r.json());
                    if (!s || !s.accessToken) return {{ok: false, error: "missing_access_token"}};
                    const metaResp = await fetch("/backend-api/conversation/{conv_id}/interpreter/download?{qs}", {{
                      headers: {{Authorization: "Bearer " + s.accessToken}}, credentials: "include"
                    }});
                    if (!metaResp.ok) return {{ok: false, status: metaResp.status, text: await metaResp.text()}};
                    const meta = await metaResp.json();
                    if (!meta || !meta.download_url) return {{ok: false, error: "missing_download_url", meta}};
                    let fileResp;
                    try {{
                      fileResp = await fetch(meta.download_url, {{credentials:"include"}});
                    }} catch (err1) {{
                      try {{
                        fileResp = await fetch(meta.download_url, {{credentials:"omit"}});
                      }} catch (err2) {{
                        return {{ok: false, error: String(err2), first_error: String(err1), url: meta.download_url}};
                      }}
                    }}
                    if (!fileResp.ok) return {{ok: false, status: fileResp.status, url: meta.download_url}};
                    const buf = await fileResp.arrayBuffer();
                    const bytes = new Uint8Array(buf);
                    let bin = "";
                    const chunk = 0x8000;
                    for (let i = 0; i < bytes.length; i += chunk) {{
                      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
                    }}
                    return {{ok: true, b64: btoa(bin), file_name: meta.file_name || null, size: bytes.length}};
                  }} catch (err) {{
                    return {{ok: false, error: String(err)}};
                  }}
                }})()""",
                    await_promise=True,
                    timeout=120.0,
                )
            except Exception as exc:
                dl = {"ok": False, "error": str(exc)}
            if not isinstance(dl, dict) or not dl.get("ok"):
                downloaded.append({"sandbox_path": sp, "file": fn, "ok": False, "detail": dl})
                if reporter:
                    reporter.emit(base_done + idx, detail=f"failed {fn}", force=True)
                continue
            if "b64" in dl:
                raw = base64.b64decode(dl["b64"])
            elif dl.get("download_url"):
                try:
                    hdrs = dl.get("request_headers") if isinstance(dl.get("request_headers"), dict) else None
                    raw = _download_url_bytes(str(dl["download_url"]), headers=hdrs, timeout=120.0)
                except Exception as exc:
                    downloaded.append(
                        {"sandbox_path": sp, "file": fn, "ok": False, "detail": {"ok": False, "error": str(exc)}}
                    )
                    if reporter:
                        reporter.emit(base_done + idx, detail=f"failed {fn}", force=True)
                    continue
            else:
                downloaded.append({"sandbox_path": sp, "file": fn, "ok": False, "detail": dl})
                if reporter:
                    reporter.emit(base_done + idx, detail=f"failed {fn}", force=True)
                continue
            out_path.write_bytes(raw)
            downloaded.append(
                {
                    "sandbox_path": sp,
                    "file": fn,
                    "ok": True,
                    "bytes": len(raw),
                    "sha256": sha256_bytes(raw),
                    "path": str(out_path),
                }
            )
            if reporter:
                reporter.emit(base_done + idx, detail=f"saved {fn} ({len(raw):,} B)", force=True)
    return downloaded


def cmd_harvest(args: argparse.Namespace) -> dict[str, Any]:
    out_dir = Path(args.out_dir)
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "harvest",
            "port": args.port,
            "conv_id": args.conv_id,
            "after_msg_id": args.after_msg_id,
            "out_dir": str(out_dir),
            "unpack_dir": str(out_dir / "unpacked"),
            "out_md": args.out_md,
        }

    targets = http_json(f"http://127.0.0.1:{args.port}/json/list")
    main_t = select_main_target(targets, args.main_target_id)
    api_t, _ = select_api_target(targets, main_t, args.auth_target_id)

    conv = fetch_latest_assistant(api_t["webSocketDebuggerUrl"], args.conv_id, min_chars=args.min_chars)
    latest = conv.get("latest")
    if not latest:
        raise RuntimeError(f"No assistant message (>= {args.min_chars} chars) found in {args.conv_id}")
    if args.after_msg_id and latest["id"] == args.after_msg_id:
        raise RuntimeError(f"Latest assistant message is still --after-msg-id ({args.after_msg_id})")

    msg_id = latest["id"]
    api_md = "\n".join(p for p in latest["parts"] if isinstance(p, str))
    expected_title = args.thread_label or conv.get("title")
    clip_md = (
        _copy_via_ui_button(main_t["webSocketDebuggerUrl"])
        if _main_target_shows_conversation(main_t, args.conv_id, expected_title=expected_title)
        else None
    )

    if _is_clipboard_verified_against_api(clip_md, api_md, min_chars=args.min_chars):
        assert clip_md is not None
        verbatim_text = clip_md
        harvest_method = "ChatGPT.exe Copy button + Windows Clipboard (cross-checked against backend-api conversation parts)"
    else:
        verbatim_text = api_md
        harvest_method = "backend-api/conversation message parts"

    _, prefix_len, prefix_sha = compute_verbatim_digest(verbatim_text)
    sandbox_paths = extract_sandbox_paths(api_md, verbatim_text)
    reporter = ProgressReporter(
        "harvest",
        total=max(1, len(sandbox_paths)),
        progress_file=getattr(args, "progress_file", None),
        enabled=not getattr(args, "quiet", False),
    )
    downloaded = _download_sandbox_files(
        api_t["webSocketDebuggerUrl"],
        args.conv_id,
        msg_id,
        sandbox_paths,
        out_dir,
        reporter=reporter,
        gizmo_id=conv.get("gizmo_id"),
    )

    unpack_dir = out_dir / "unpacked"
    if unpack_dir.exists():
        shutil.rmtree(unpack_dir)
    unpack_dir.mkdir(parents=True, exist_ok=True)
    zip_entries: dict[str, list[dict[str, Any]]] = {}
    for item in downloaded:
        if item.get("ok") and item["file"].endswith(".zip"):
            zip_entries[item["file"]] = safe_unpack_zip(item["path"], unpack_dir)

    ledger = build_provenance_ledger(
        conv_id=args.conv_id,
        msg_id=msg_id,
        harvest_method=harvest_method,
        prefix_bytes=prefix_len,
        prefix_sha256=prefix_sha,
        downloaded=downloaded,
        out_dir=str(out_dir),
        project_label=args.project_label,
        thread_label=args.thread_label,
        input_bundle=args.input_bundle,
        dossier=args.dossier,
    )
    md_meta = write_harvest_markdown(args.out_md, verbatim_text, ledger)
    reporter.emit(len(sandbox_paths), max(1, len(sandbox_paths)), detail="harvest complete", force=True)
    return {
        "ok": True,
        "action": "harvest",
        "conv_id": args.conv_id,
        "msg_id": msg_id,
        "harvest_method": harvest_method,
        "sandbox_paths": sandbox_paths,
        "downloaded": downloaded,
        "zip_entries": zip_entries,
        **md_meta,
    }


def _parse_sort_ts(val: Any) -> float:
    """Convert epoch int/float or ISO-8601 timestamp into sortable float seconds."""
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str) and val.strip():
        s = val.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)
        try:
            return datetime.fromisoformat(s).timestamp()
        except ValueError:
            return 0.0
    return 0.0


def cmd_list_conversations(args: argparse.Namespace) -> dict[str, Any]:
    """List recent Cloud conversations globally and under --gizmo-id via auth webview."""
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "list-conversations",
            "port": args.port,
            "gizmo_id": args.gizmo_id,
            "limit": args.limit,
        }

    main_t, auth_t = ensure_auth_target(args.port, args.main_target_id, args.auth_target_id)
    sidebar_links: list[dict[str, str]] = []
    with CDPClient(main_t["webSocketDebuggerUrl"], timeout=20.0) as cm:
        cm.call("Runtime.enable")
        links = cm.evaluate(
            """(() => Array.from(document.querySelectorAll("a[href*='/c/']"))
              .map(a => ({href: a.getAttribute("href") || "", text: (a.innerText || "").trim()})))()""",
            await_promise=False,
        )
        if isinstance(links, list):
            sidebar_links = [x for x in links if isinstance(x, dict)]

    gizmo_id = args.gizmo_id or ""
    js = f"""(async () => {{
      try {{
        const gid = {json.dumps(gizmo_id)};
        if (location.protocol === "app:") {{
          {MXC_REQUEST_HELPER_JS}
          const {{ Request }} = await __resolveMxcRequest();
          let globalStatus = 200;
          let globalItems = [];
          try {{
            const gData = await Request.safeGet("/conversations", {{
              parameters: {{ query: {{ offset: 0, limit: {int(args.limit)}, order: "updated" }} }}
            }});
            globalItems = (gData && gData.items) || [];
          }} catch (gErr) {{
            globalStatus = gErr?.status || 500;
          }}
          let gizmoStatus = null;
          let gizmoItems = [];
          let gizmoErr = null;
          if (gid) {{
            try {{
              const zData = await Request.safeGet("/gizmos/{{gizmo_id}}/conversations", {{
                parameters: {{ path: {{ gizmo_id: gid }}, query: {{ cursor: "0" }} }}
              }});
              gizmoStatus = 200;
              gizmoItems = (zData && (zData.items || zData.conversations)) || [];
            }} catch (zErr) {{
              gizmoStatus = zErr?.status || 500;
              gizmoErr = String(zErr);
            }}
          }}
          if (globalStatus !== 200 && (!gid || gizmoStatus !== 200)) {{
            return {{ok: false, globalStatus, gizmoStatus, gizmoErr}};
          }}
          return {{ok: true, globalStatus, globalItems, gizmoStatus, gizmoItems, gizmoErr}};
        }}
        const s = await fetch("/api/auth/session", {{credentials:"include"}}).then(r=>r.json());
        if (!s || !s.accessToken) return {{ok: false, error: "missing_access_token"}};
        const headers = {{Authorization: "Bearer " + s.accessToken}};
        const gResp = await fetch("/backend-api/conversations?offset=0&limit={int(args.limit)}&order=updated", {{
          headers, credentials: "include"
        }});
        const globalStatus = gResp.status;
        const globalItems = gResp.ok ? ((await gResp.json()).items || []) : [];
        let gizmoStatus = null;
        let gizmoItems = [];
        let gizmoErr = null;
        if (gid) {{
          const zResp = await fetch("/backend-api/gizmos/" + encodeURIComponent(gid) + "/conversations?cursor=0", {{
            headers, credentials: "include"
          }});
          gizmoStatus = zResp.status;
          if (zResp.ok) {{
            const zData = await zResp.json();
            gizmoItems = zData.items || zData.conversations || [];
          }} else {{
            gizmoErr = await zResp.text();
          }}
        }}
        if (!gResp.ok && (!gid || gizmoStatus !== 200)) {{
          return {{ok: false, globalStatus, gizmoStatus, gizmoErr}};
        }}
        return {{ok: true, globalStatus, globalItems, gizmoStatus, gizmoItems, gizmoErr}};
      }} catch (err) {{
        return {{ok: false, error: String(err)}};
      }}
    }})()"""
    with CDPClient(auth_t["webSocketDebuggerUrl"], timeout=90.0) as ca:
        ca.call("Runtime.enable")
        data = ca.evaluate(js, await_promise=True, timeout=90.0)
    if not isinstance(data, dict) or not data.get("ok"):
        raise RuntimeError(f"list-conversations failed: {data}")

    by_id: dict[str, dict[str, Any]] = {}
    for source, items in [("global", data.get("globalItems") or []), ("gizmo", data.get("gizmoItems") or [])]:
        for item in items:
            if not isinstance(item, dict):
                continue
            cid = item.get("id") or item.get("conversation_id")
            if not cid:
                continue
            entry = by_id.setdefault(
                cid,
                {
                    "id": cid,
                    "title": item.get("title"),
                    "create_time": item.get("create_time"),
                    "update_time": item.get("update_time"),
                    "gizmo_id": item.get("gizmo_id"),
                    "is_archived": item.get("is_archived"),
                    "sources": [],
                },
            )
            if source not in entry["sources"]:
                entry["sources"].append(source)
            if source == "gizmo" and not entry.get("gizmo_id") and args.gizmo_id:
                entry["gizmo_id"] = args.gizmo_id
            for k in ("title", "create_time", "update_time", "gizmo_id"):
                if not entry.get(k) and item.get(k):
                    entry[k] = item.get(k)

    conversations = sorted(by_id.values(), key=lambda x: _parse_sort_ts(x.get("update_time")), reverse=True)
    return {
        "ok": True,
        "action": "list-conversations",
        "gizmo_id": args.gizmo_id,
        "global_status": data.get("globalStatus"),
        "gizmo_status": data.get("gizmoStatus"),
        "gizmo_error": data.get("gizmoErr"),
        "count": len(conversations),
        "conversations": conversations,
        "sidebar_links": sidebar_links,
    }


def _format_thread_markdown(
    chain: dict[str, Any],
    code_files: list[dict[str, Any]],
    per_turn_downloads: dict[int, list[dict[str, Any]]],
    *,
    project_label: str | None = None,
    thread_label: str | None = None,
) -> str:
    """Format reconstructed multi-turn conversation chronologically into Markdown."""
    turns = chain.get("turns") or []
    role_counts: dict[str, int] = {}
    for t in turns:
        r = str(t.get("role") or "unknown")
        role_counts[r] = role_counts.get(r, 0) + 1

    lines: list[str] = [
        f"# Cloud ChatGPT Pro Thread Harvest: {chain.get('title') or thread_label or chain.get('conv_id')}",
        "",
        f"- **Conversation ID**: `{chain.get('conv_id')}`",
    ]
    if project_label:
        lines.append(f"- **Project**: `{project_label}`")
    if thread_label:
        lines.append(f"- **Thread**: `{thread_label}`")
    lines.extend(
        [
            f"- **Slice Mode**: `{chain.get('slice_mode')}` (after_msg_id=`{chain.get('after_msg_id')}`)",
            f"- **Chain Coverage**: `{chain.get('sliced_nodes')}` sliced nodes / `{chain.get('full_chain_nodes')}` total active-branch nodes",
            f"- **Harvested Turns**: `{len(turns)}` ({json.dumps(role_counts, ensure_ascii=False)})",
            "",
        ]
    )

    code_by_idx = {c["turn_idx"]: c for c in code_files}
    for idx, t in enumerate(turns, start=1):
        role = str(t.get("role") or "unknown")
        ctype = str(t.get("content_type") or "")
        recipient = str(t.get("recipient") or "")
        msg_id = str(t.get("msg_id") or "")
        model = str(t.get("model_slug") or "")
        label = role.upper()
        if recipient and recipient != "all":
            label = f"{label} -> {recipient}"
        if ctype:
            label = f"{label} [{ctype}]"
        hdr = f"## Turn {idx:03d} — {label} (`{msg_id}`)"
        lines.append(hdr)
        meta_bits: list[str] = []
        if t.get("create_time") is not None:
            meta_bits.append(f"create_time={t['create_time']}")
        if model:
            meta_bits.append(f"model={model}")
        if meta_bits:
            lines.append("- " + " | ".join(meta_bits))
        if t.get("attachments"):
            att_desc = ", ".join(f"{a.get('name')} ({a.get('size')} B)" for a in t["attachments"])
            lines.append(f"- **Attachments**: {att_desc}")
        if idx in code_by_idx:
            cinfo = code_by_idx[idx]
            lines.append(f"- **Saved Code/Tool Cell**: `{cinfo['file']}` ({cinfo['bytes']} B, `sha256={cinfo['sha256']}`)")
        if idx in per_turn_downloads:
            for d in per_turn_downloads[idx]:
                status = f"OK {d.get('bytes')} B" if d.get("ok") else f"FAILED ({d.get('detail')})"
                lines.append(f"- **Sandbox File**: `{d.get('file')}` (`{d.get('sandbox_path')}`) -> {status}")
        lines.append("")
        text = (t.get("text") or "").rstrip("\n")
        if ctype == "code" or recipient in {"python", "ace", "bash"} or role == "tool":
            lang = "python" if (recipient in {"python", "ace"} or ctype == "code") else "text"
            fence = "````" if "```" in text else "```"
            lines.append(f"{fence}{lang}")
            lines.append(text)
            lines.append(fence)
        else:
            lines.append(text)
        lines.append("")
    return sanitize_markdown_text("\n".join(lines).rstrip("\n") + "\n")


def cmd_harvest_thread(args: argparse.Namespace) -> dict[str, Any]:
    """Losslessly harvest all (or post-after_msg_id) turns, code cells, and sandbox deliverables of a thread."""
    out_dir = Path(args.out_dir)
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "harvest-thread",
            "port": args.port,
            "conv_id": args.conv_id,
            "after_msg_id": args.after_msg_id,
            "out_dir": str(out_dir),
            "out_md": args.out_md,
            "skip_download": bool(args.skip_download),
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    _, auth_t = ensure_auth_target(
        args.port,
        args.main_target_id,
        args.auth_target_id,
        bootstrap_label=args.thread_label,
    )
    conv = fetch_conversation_raw(auth_t["webSocketDebuggerUrl"], args.conv_id, timeout=180.0)
    raw_path = out_dir / "conversation_raw.json"
    raw_path.write_text(json.dumps(conv, ensure_ascii=False, indent=2), encoding="utf-8")

    chain = reconstruct_conversation_chain(conv, args.after_msg_id)
    turns_path = out_dir / "turns_harvested.json"
    turns_path.write_text(json.dumps(chain, ensure_ascii=False, indent=2), encoding="utf-8")

    code_cells_dir = out_dir / "code_cells"
    code_cells_dir.mkdir(parents=True, exist_ok=True)
    code_files: list[dict[str, Any]] = []
    for idx, turn in enumerate(chain["turns"], start=1):
        role = str(turn.get("role") or "unknown")
        ctype = str(turn.get("content_type") or "")
        recipient = str(turn.get("recipient") or "")
        msg_id = str(turn.get("msg_id") or turn.get("node_id") or f"turn{idx}")
        if ctype == "code" or recipient in {"python", "ace", "bash"} or role == "tool":
            ext = ".py" if (recipient in {"python", "ace"} or ctype == "code") else ".txt"
            fname = f"{idx:03d}_{role}_{msg_id[:8]}{ext}"
            fpath = code_cells_dir / fname
            clean_cell_text = sanitize_markdown_text(turn.get("text") or "").rstrip("\n") + "\n"
            content_bytes = clean_cell_text.encode("utf-8")
            fpath.write_bytes(content_bytes)
            code_files.append(
                {
                    "turn_idx": idx,
                    "msg_id": msg_id,
                    "role": role,
                    "recipient": recipient,
                    "content_type": ctype,
                    "file": fname,
                    "path": str(fpath),
                    "bytes": len(content_bytes),
                    "sha256": sha256_bytes(content_bytes),
                }
            )

    all_downloaded: list[dict[str, Any]] = []
    per_turn_downloads: dict[int, list[dict[str, Any]]] = {}
    zip_entries: dict[str, list[dict[str, Any]]] = {}
    if not args.skip_download:
        total_dl = sum(len(t.get("sandbox_paths") or []) for t in chain["turns"])
        reporter = ProgressReporter(
            "harvest-thread",
            total=max(1, total_dl),
            progress_file=getattr(args, "progress_file", None),
            enabled=not getattr(args, "quiet", False),
        )
        base_done = 0
        for idx, turn in enumerate(chain["turns"], start=1):
            sboxes = turn.get("sandbox_paths") or []
            if not sboxes:
                continue
            msg_id = str(turn.get("msg_id") or turn.get("node_id") or f"turn{idx}")
            dl_dir = out_dir / "downloads" / f"{idx:03d}_{msg_id[:8]}"
            dl_items = _download_sandbox_files(
                auth_t["webSocketDebuggerUrl"],
                args.conv_id,
                msg_id,
                sboxes,
                dl_dir,
                reporter=reporter,
                base_done=base_done,
                gizmo_id=conv.get("gizmo_id") or conv.get("conversation_template_id"),
            )
            base_done += len(sboxes)
            per_turn_downloads[idx] = dl_items
            all_downloaded.extend(dl_items)
            has_zip = any(it.get("ok") and it["file"].endswith(".zip") for it in dl_items)
            if has_zip:
                unpack_dir = dl_dir / "unpacked"
                if unpack_dir.exists():
                    shutil.rmtree(unpack_dir)
                unpack_dir.mkdir(parents=True, exist_ok=True)
                for it in dl_items:
                    if it.get("ok") and it["file"].endswith(".zip"):
                        key = f"{idx:03d}_{msg_id[:8]}/{it['file']}"
                        zip_entries[key] = safe_unpack_zip(it["path"], unpack_dir)
        reporter.emit(total_dl, max(1, total_dl), detail="harvest-thread complete", force=True)

    verbatim_text = _format_thread_markdown(
        chain,
        code_files,
        per_turn_downloads,
        project_label=args.project_label,
        thread_label=args.thread_label or chain.get("title"),
    )
    _, prefix_len, prefix_sha = compute_verbatim_digest(verbatim_text)
    last_assistant_id = next(
        (str(t.get("msg_id")) for t in reversed(chain["turns"]) if t.get("role") == "assistant"),
        str(chain.get("current_node") or args.conv_id),
    )
    ledger = build_provenance_ledger(
        conv_id=args.conv_id,
        msg_id=last_assistant_id,
        harvest_method="backend-api/conversation full chain reconstruction + interpreter/download",
        prefix_bytes=prefix_len,
        prefix_sha256=prefix_sha,
        downloaded=all_downloaded,
        out_dir=str(out_dir),
        project_label=args.project_label,
        thread_label=args.thread_label or chain.get("title"),
    )
    md_meta = write_harvest_markdown(args.out_md, verbatim_text, ledger)
    return {
        "ok": True,
        "action": "harvest-thread",
        "conv_id": args.conv_id,
        "title": chain.get("title"),
        "slice_mode": chain.get("slice_mode"),
        "after_msg_id": args.after_msg_id,
        "full_chain_nodes": chain.get("full_chain_nodes"),
        "sliced_nodes": chain.get("sliced_nodes"),
        "turns_count": len(chain["turns"]),
        "code_cells_count": len(code_files),
        "downloaded": all_downloaded,
        "zip_entries": zip_entries,
        "raw_json": str(raw_path),
        "turns_json": str(turns_path),
        **md_meta,
    }


def _cdp_click_xy(c: CDPClient, x: float, y: float, clicks: int = 1) -> None:
    """Dispatch real mouse movement and click events at (x, y) in the active page."""
    c.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y, "button": "left"})
    time.sleep(0.04)
    for k in range(1, clicks + 1):
        c.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": k})
        time.sleep(0.03)
        c.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": k})
        time.sleep(0.05)


SPACE_CREATE_FOLDER_DIALOG_JS = """(() => {
  const getAttr = (el, name) => (el && typeof el.getAttribute === "function" ? (el.getAttribute(name) || "") : "");
  const isVisible = el => {
    if (!el) return false;
    if (el.hidden === true || (typeof el.hasAttribute === "function" && el.hasAttribute("hidden"))) return false;
    if (getAttr(el, "aria-hidden").toLowerCase() === "true") return false;
    const r = typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
    if (!r || r.width <= 0 || r.height <= 0) return false;
    if (typeof getComputedStyle === "function") {
      try {
        const cs = getComputedStyle(el);
        const vis = cs ? String(cs.visibility || "").toLowerCase() : "";
        const disp = cs ? String(cs.display || "").toLowerCase() : "";
        if (vis === "hidden" || vis === "collapse" || disp === "none") {
          return false;
        }
      } catch (_err) {}
    }
    return true;
  };
  const isHoverCardOrTooltip = el => {
    const role = getAttr(el, "role").toLowerCase();
    if (role === "tooltip") return true;
    const cls = typeof el.className === "string" ? el.className : getAttr(el, "class");
    const meta = [
      el.id || getAttr(el, "id"),
      getAttr(el, "data-testid"),
      getAttr(el, "data-slot"),
      getAttr(el, "aria-label"),
      cls,
    ].join(" ").toLowerCase();
    if (/hover[-_]?card|tooltip/.test(meta)) return true;
    if (typeof el.closest === "function") {
      try {
        if (el.closest('[id*="hover-card"], [data-testid*="hover-card"], [data-slot*="hover-card"], [class*="hover-card"], [role="tooltip"]')) {
          return true;
        }
      } catch (_err) {}
    }
    return false;
  };
  const isTextInput = inp => {
    const t = String(inp.type || getAttr(inp, "type") || "text").toLowerCase();
    return !["hidden", "file", "checkbox", "radio", "button", "submit", "reset"].includes(t) && !inp.disabled;
  };
  const dialogs = Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"]'));
  const candidates = [];
  dialogs.forEach((d, idx) => {
    if (isHoverCardOrTooltip(d)) return;
    const dataState = getAttr(d, "data-state").toLowerCase();
    if (dataState === "closed") return;
    if (!isVisible(d)) return;
    const inputs = typeof d.querySelectorAll === "function" ? Array.from(d.querySelectorAll("input")) : [];
    const buttons = typeof d.querySelectorAll === "function" ? Array.from(d.querySelectorAll("button")) : [];
    const input = inputs.find(x => isTextInput(x) && isVisible(x)) || null;
    const btn = buttons.find(x => isVisible(x) && ["创建", "Create"].includes((x.innerText || "").trim())) || null;
    const score =
      (input ? 8 : 0) +
      (btn ? 8 : 0) +
      (dataState === "open" ? 4 : 0) +
      (getAttr(d, "aria-modal").toLowerCase() === "true" ? 2 : 0);
    candidates.push({ d, idx, dataState, input, btn, score });
  });
  if (!candidates.length) return null;
  candidates.sort((a, b) => (b.score - a.score) || (b.idx - a.idx));
  const best = candidates[0];
  if (best.input && typeof best.input.focus === "function") best.input.focus();
  const br = best.btn ? best.btn.getBoundingClientRect() : null;
  return {
    hasInput: Boolean(best.input),
    btnRect: br ? [br.x + br.width / 2, br.y + br.height / 2] : null,
    dialogCount: dialogs.length,
    visibleDialogCount: candidates.length,
    dataState: best.dataState || null,
    dialogId: (best.d.id || getAttr(best.d, "id")) || null,
  };
})()"""


def _space_create_folder_via_dialog(c: CDPClient, folder_name: str, context_label: str) -> None:
    """Click 新建/创建 -> 文件夹 -> insert folder_name -> click 创建 inside ChatGPT Space."""
    nb = c.evaluate(
        """(() => {
          const b = Array.from(document.querySelectorAll("button")).find(
            x => ["新建", "创建"].includes((x.innerText||"").trim())
              && x.getBoundingClientRect().width > 0
              && x.getBoundingClientRect().height > 0
              && x.getBoundingClientRect().x > 300
          );
          if (!b) return null;
          const r = b.getBoundingClientRect();
          return [r.x + r.width/2, r.y + r.height/2];
        })()""",
        await_promise=False,
    )
    if not nb:
        raise RuntimeError(f"Could not find '新建'/'创建' button inside {context_label!r}")
    _cdp_click_xy(c, nb[0], nb[1], clicks=1)
    time.sleep(0.8)
    mi = c.evaluate(
        """(() => {
          const item = Array.from(document.querySelectorAll("[role=menuitem]")).find(e => {
            const r = e.getBoundingClientRect();
            return r.width > 0 && r.height > 0 && (e.innerText||"").includes("文件夹");
          });
          if (!item) return null;
          const r = item.getBoundingClientRect();
          return [r.x + r.width/2, r.y + r.height/2];
        })()""",
        await_promise=False,
    )
    if not mi:
        raise RuntimeError("Could not locate '文件夹' menuitem in Space dropdown")
    _cdp_click_xy(c, mi[0], mi[1], clicks=1)
    dlg = None
    for delay in (0.8, 0.5, 0.5, 0.5):
        time.sleep(delay)
        dlg = c.evaluate(SPACE_CREATE_FOLDER_DIALOG_JS, await_promise=False)
        if dlg and dlg.get("hasInput") and dlg.get("btnRect"):
            break
    if not dlg or not dlg.get("hasInput") or not dlg.get("btnRect"):
        raise RuntimeError(f"Space create-folder dialog not ready: {dlg}")
    c.call("Input.insertText", {"text": folder_name})
    time.sleep(0.4)
    _cdp_click_xy(c, dlg["btnRect"][0], dlg["btnRect"][1], clicks=1)
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        time.sleep(0.8)
        if folder_name in _space_read_crumbs(c) or _space_find_folder_row_pos(c, folder_name):
            break


def _space_find_folder_row_pos(c: CDPClient, folder_name: str) -> list[float] | None:
    return c.evaluate(
        f"""(() => {{
          const rows = Array.from(document.querySelectorAll("[role=row], table tr"));
          const row = rows.find(r => {{
            const br = r.getBoundingClientRect();
            return br.width > 0 && br.height > 0 && (r.innerText||"").trim().startsWith({json.dumps(folder_name)});
          }});
          if (!row) return null;
          row.scrollIntoView({{block: "center"}});
          const r = row.getBoundingClientRect();
          return [r.x + 80, r.y + r.height/2];
        }})()""",
        await_promise=False,
    )


def _space_read_crumbs(c: CDPClient) -> list[str]:
    res = c.evaluate(
        """(() => Array.from(document.querySelectorAll("button, a, span, div"))
          .filter(e => e.children.length === 0 && e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().x > 250 && e.getBoundingClientRect().y < 140)
          .map(e => (e.innerText || "").trim()).filter(Boolean))()""",
        await_promise=False,
    )
    return list(res) if isinstance(res, list) else []


SPACE_YOUR_ITEMS_POS_JS = """(() => {
  const sel = "button, [role=tab], [role=menuitem], [role=link], a, div, span";
  const clickSel = "button, [role=tab], [role=menuitem], [role=link], [role=button], a";
  const isLeaf = e => {
    const kids = e.children ? Array.from(e.children) : [];
    return kids.length === 0 || !kids.some(ch => (ch.innerText || "").trim());
  };
  const isClickable = e => {
    if (typeof e.closest === "function" && e.closest(clickSel)) return true;
    const tag = (e.tagName || "").toUpperCase();
    const role = (typeof e.getAttribute === "function" ? (e.getAttribute("role") || "") : "").toLowerCase();
    return tag === "BUTTON" || tag === "A" || ["tab", "menuitem", "link", "button"].includes(role);
  };
  const hasPointer = e => {
    if (typeof getComputedStyle !== "function") return false;
    try {
      return getComputedStyle(e).cursor === "pointer"
        || Boolean(e.parentElement && getComputedStyle(e.parentElement).cursor === "pointer");
    } catch (_err) {
      return false;
    }
  };
  const candidates = [];
  for (const e of Array.from(document.querySelectorAll(sel))) {
    if ((e.innerText || "").trim() !== "你的条目") continue;
    if (!isLeaf(e)) continue;
    if (typeof e.closest === "function" && e.closest("[role=row], table tr")) continue;
    const r = e.getBoundingClientRect();
    if (!r || r.width <= 0 || r.height <= 0) continue;
    const score = (isClickable(e) ? 4 : 0) + (hasPointer(e) ? 2 : 0) + (r.x < 260 ? 3 : (r.x < 350 ? 1 : 0));
    candidates.push({ r, score });
  }
  if (!candidates.length) return null;
  candidates.sort((a, b) => (b.score - a.score) || (a.r.x - b.r.x) || (a.r.y - b.r.y));
  const best = candidates[0].r;
  return [best.x + best.width / 2, best.y + best.height / 2];
})()"""


def _space_find_your_items_pos(c: CDPClient) -> list[float] | None:
    """Locate visible Space '你的条目' nav item across classic button/tab and 26.1117 span/div sidebar DOM."""
    pos = c.evaluate(SPACE_YOUR_ITEMS_POS_JS, await_promise=False)
    if isinstance(pos, list) and len(pos) == 2:
        return [float(pos[0]), float(pos[1])]
    return None


def _space_navigate_project_root(c: CDPClient, project_folder: str, create_if_missing: bool = False) -> None:
    """Navigate inside ChatGPT.exe Space UI to Space -> 你的条目 -> <project_folder>."""
    clicked_space_nav = False
    for target_label, max_x in [("资料空间", 220), ("全部", 350)]:
        pos = c.evaluate(
            f"""(() => {{
              const el = Array.from(document.querySelectorAll("button, a, div, span")).find(e => {{
                if (e.children.length !== 0 || (e.innerText || "").trim() !== {json.dumps(target_label)}) return false;
                const r = e.getBoundingClientRect();
                return r.width > 0 && r.height > 0 && r.x < {max_x};
              }});
              if (!el) return null;
              const r = el.getBoundingClientRect();
              return [r.x + r.width/2, r.y + r.height/2];
            }})()""",
            await_promise=False,
        )
        if pos:
            if target_label == "资料空间":
                clicked_space_nav = True
            _cdp_click_xy(c, pos[0], pos[1], clicks=1)
            time.sleep(1.5)

    your_pos = _space_find_your_items_pos(c)
    if not your_pos and clicked_space_nav:
        for _ in range(3):
            time.sleep(1.0)
            your_pos = _space_find_your_items_pos(c)
            if your_pos:
                break
    if not your_pos:
        raise RuntimeError(
            f"Space navigation item '你的条目' not found; refusing to search or create project folder {project_folder!r}"
        )
    _cdp_click_xy(c, your_pos[0], your_pos[1], clicks=1)
    time.sleep(1.5)

    proj_pos = _space_find_folder_row_pos(c, project_folder)
    if not proj_pos:
        for _ in range(2):
            time.sleep(1.0)
            proj_pos = _space_find_folder_row_pos(c, project_folder)
            if proj_pos:
                break
    if not proj_pos and create_if_missing:
        _space_create_folder_via_dialog(c, project_folder, "你的条目")
        if project_folder in _space_read_crumbs(c):
            return
        proj_pos = _space_find_folder_row_pos(c, project_folder)
    if not proj_pos:
        raise RuntimeError(
            f"Space project folder {project_folder!r} not found under 你的条目 "
            "(refusing to auto-create top-level project folder without --create-project-if-missing)"
        )
    _cdp_click_xy(c, proj_pos[0], proj_pos[1], clicks=1)
    time.sleep(2.0)


def _space_enter_or_create_subfolder(
    c: CDPClient,
    project_folder: str,
    subfolder: str | None,
    *,
    create_project_if_missing: bool = False,
    create_subfolder_if_missing: bool = True,
) -> None:
    """Open or create an optional subfolder inside the Space project folder."""
    if not subfolder:
        _space_navigate_project_root(c, project_folder, create_if_missing=create_project_if_missing)
        return
    if subfolder in _space_read_crumbs(c):
        return

    _space_navigate_project_root(c, project_folder, create_if_missing=create_project_if_missing)
    fpos = _space_find_folder_row_pos(c, subfolder)
    if not fpos and create_subfolder_if_missing:
        _space_create_folder_via_dialog(c, subfolder, project_folder)
        if subfolder in _space_read_crumbs(c):
            return
        fpos = _space_find_folder_row_pos(c, subfolder)
    if not fpos:
        raise RuntimeError(f"Could not locate Space subfolder {subfolder!r} inside {project_folder!r}")
    _cdp_click_xy(c, fpos[0], fpos[1], clicks=1)
    time.sleep(2.0)


def _space_list_names(c: CDPClient) -> set[str]:
    """Read item names strictly from folder table rows, ignoring floating upload progress toasts."""
    names = c.evaluate(
        """(() => {
          const out = new Set();
          for (const r of document.querySelectorAll("[role=row], table tr")) {
            const rect = r.getBoundingClientRect();
            if (rect.width <= 0 || rect.y <= 110) continue;
            const leaves = Array.from(r.querySelectorAll("*"))
              .filter(e => e.children.length === 0 && (e.innerText || "").trim())
              .map(e => (e.innerText || "").trim());
            if (leaves.length && leaves[0] !== "名称") {
              out.add(leaves[0]);
            }
          }
          for (const b of document.querySelectorAll('button[aria-label^="打开 "][aria-label$=" 的操作菜单"]')) {
            const a = (b.getAttribute("aria-label") || "").trim();
            const m = a.match(/^打开\\s+(.+?)\\s+的操作菜单$/);
            if (m) out.add(m[1]);
          }
          return Array.from(out);
        })()""",
        await_promise=False,
    )
    return set(names or [])


def _space_pick_upload_input(c: CDPClient) -> int:
    c.call("DOM.enable")
    inputs = c.evaluate(
        """(() => Array.from(document.querySelectorAll("input[type=file]")).map((el, i) => ({
          idx: i,
          parentCls: el.parentElement?.className || "",
          parentText: (el.parentElement?.innerText || "").replace(/\\s+/g," ").trim().slice(0,40)
        })))()""",
        await_promise=False,
    )
    doc = c.call("DOM.getDocument", {"depth": -1})
    node_ids = c.call("DOM.querySelectorAll", {"nodeId": doc["root"]["nodeId"], "selector": "input[type=file]"})["nodeIds"]
    idx = next(
        (x["idx"] for x in inputs if "pageActions" in x["parentCls"] or "新建" in x["parentText"]),
        len(node_ids) - 1,
    )
    return node_ids[idx]


def _resolve_space_files(files: list[str], dirs: list[str], manifest_json: str | None) -> dict[str, list[Path]]:
    """Resolve explicit files, directories, or a folder->paths JSON manifest and validate existence."""
    plan: dict[str, list[Path]] = {}
    if manifest_json:
        raw = json.loads(Path(manifest_json).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise RuntimeError("--manifest-json must map subfolder names to lists of file paths")
        for key, items in raw.items():
            plan[key] = [Path(p).resolve() for p in items]
    else:
        collected: list[Path] = [Path(f).resolve() for f in files]
        for d in dirs:
            dp = Path(d).resolve()
            if not dp.is_dir():
                raise FileNotFoundError(f"Not a directory: {dp}")
            collected.extend(sorted(p for p in dp.iterdir() if p.is_file()))
        if not collected:
            raise RuntimeError("No input files specified (--file, --dir, or --manifest-json)")
        plan[""] = collected

    for folder, paths in plan.items():
        if not paths:
            raise RuntimeError(f"Empty file list for folder {folder!r}")
        for p in paths:
            if not p.is_file():
                raise FileNotFoundError(f"Space upload file does not exist: {p}")
    return plan


def cmd_space_sync(args: argparse.Namespace) -> dict[str, Any]:
    """Upload persistent baseline files directly into ChatGPT Space (资料空间) with live progress."""
    raw_plan = _resolve_space_files(args.file or [], args.dir or [], args.manifest_json)
    if args.subfolder and "" in raw_plan:
        raw_plan = {args.subfolder: raw_plan.pop("")}

    total_files = sum(len(v) for v in raw_plan.values())
    create_project_if_missing = bool(getattr(args, "create_project_if_missing", False))
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "space-sync",
            "port": args.port,
            "project_folder": args.project_folder,
            "create_project_if_missing": create_project_if_missing,
            "total_files": total_files,
            "folders": {k or "(root)": [str(p) for p in v] for k, v in raw_plan.items()},
        }

    reporter = ProgressReporter(
        "space-sync",
        total=total_files,
        progress_file=getattr(args, "progress_file", None),
        enabled=not getattr(args, "quiet", False),
    )
    targets = http_json(f"http://127.0.0.1:{args.port}/json/list")
    main_t = select_main_target(targets, args.main_target_id)
    summary: dict[str, dict[str, Any]] = {}
    done_global = 0
    large_threshold = int(args.large_mb * 1024 * 1024)

    with CDPClient(main_t["webSocketDebuggerUrl"], timeout=45.0) as c:
        c.call("Runtime.enable")
        c.call("DOM.enable")
        for folder, paths in raw_plan.items():
            target_sub = folder or None
            reporter.emit(done_global, detail=f"entering {args.project_folder}/{target_sub or ''}", force=True)
            _space_enter_or_create_subfolder(
                c,
                args.project_folder,
                target_sub,
                create_project_if_missing=create_project_if_missing,
                create_subfolder_if_missing=True,
            )
            existing = _space_list_names(c)
            todo = [p for p in paths if p.name not in existing]
            skipped = [p.name for p in paths if p.name in existing]
            done_global += len(skipped)
            if skipped:
                reporter.emit(done_global, detail=f"{folder or '(root)'}: {len(skipped)} already in Space", force=True)

            uploaded_ok: list[str] = []
            missing_after: list[str] = []
            small = [p for p in todo if p.stat().st_size < large_threshold]
            large = [p for p in todo if p.stat().st_size >= large_threshold]

            groups = [small[i : i + args.batch_size] for i in range(0, len(small), args.batch_size)]
            groups.extend([lp] for lp in large)
            for grp in groups:
                timeout_s = args.large_timeout_sec if any(p.stat().st_size >= large_threshold for p in grp) else args.timeout_sec
                label = grp[0].name if len(grp) == 1 else f"{len(grp)} files ({grp[0].name}...)"
                reporter.emit(done_global, detail=f"uploading {label}", force=True)
                c.evaluate(
                    """(() => {
                      const closeBtn = document.querySelector('button[aria-label="关闭上传进度"]');
                      if (closeBtn) closeBtn.click();
                      for (const inp of document.querySelectorAll("input[type=file]")) inp.value = "";
                    })()""",
                    await_promise=False,
                )
                time.sleep(0.3)
                nid = _space_pick_upload_input(c)
                c.call("DOM.setFileInputFiles", {"nodeId": nid, "files": [str(p) for p in grp]})
                expected = [p.name for p in grp]
                deadline = time.monotonic() + timeout_s
                ready_names: list[str] = []
                while time.monotonic() < deadline:
                    time.sleep(2.0)
                    vis = _space_list_names(c)
                    st = c.evaluate(
                        """(() => {
                          const texts = Array.from(document.querySelectorAll("*"))
                            .filter(e => e.children.length === 0 && e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().x > 350 && e.getBoundingClientRect().y > 110)
                            .map(e => (e.innerText || "").trim())
                            .filter(Boolean);
                          const processing = texts.filter(t => t.includes("处理中") || t.includes("上传中") || t.includes("Uploading"));
                          return {processing};
                        })()""",
                        await_promise=False,
                    )
                    ready_names = [n for n in expected if n in vis]
                    reporter.emit(
                        done_global + len(ready_names),
                        detail=f"processing {label} (visible={len(ready_names)}/{len(expected)} pending={len(st.get('processing') or [])})",
                    )
                    if len(ready_names) == len(expected) and not st.get("processing"):
                        break
                vis_end = _space_list_names(c)
                ok_batch = [n for n in expected if n in vis_end]
                miss_batch = [n for n in expected if n not in vis_end]
                uploaded_ok.extend(ok_batch)
                missing_after.extend(miss_batch)
                done_global += len(ok_batch)
                reporter.emit(done_global, detail=f"finished {label} (miss={len(miss_batch)})", force=True)

            summary[folder or "(root)"] = {
                "total": len(paths),
                "already_present": len(skipped),
                "uploaded_ok": len(uploaded_ok),
                "missing_after": missing_after,
            }

    return {
        "ok": all(not v["missing_after"] for v in summary.values()),
        "action": "space-sync",
        "project_folder": args.project_folder,
        "total_files": total_files,
        "folders": summary,
    }


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--port", type=int, default=argparse.SUPPRESS, help=f"CDP port (default {DEFAULT_PORT})")
    common.add_argument("--main-target-id", default=argparse.SUPPRESS, help="Override main page target ID")
    common.add_argument("--auth-target-id", default=argparse.SUPPRESS, help="Override auth webview target ID")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Print planned action without side effects")
    common.add_argument("--quiet", action="store_true", default=argparse.SUPPRESS, help="Suppress stderr progress bar output")
    common.add_argument("--progress-file", default=argparse.SUPPRESS, help="Write JSON progress snapshots to this path")

    parser = argparse.ArgumentParser(
        description="CDP 9224 CLI for Cloud ChatGPT Pro (gpt-6-pro) audits via ChatGPT.exe"
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"CDP port (default {DEFAULT_PORT})")
    parser.add_argument("--main-target-id", default=None, help="Override main page target ID")
    parser.add_argument("--auth-target-id", default=None, help="Override auth webview target ID")
    parser.add_argument("--dry-run", action="store_true", help="Print planned action without side effects")
    parser.add_argument("--quiet", action="store_true", help="Suppress stderr progress bar output")
    parser.add_argument("--progress-file", default=None, help="Write JSON progress snapshots to this path")

    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", parents=[common], help="Inspect /json/version, /json/list, mode/model/hasStop/alerts")

    p_launch = sub.add_parser("launch", parents=[common], help="Launch ChatGPT.exe detached with CDP enabled")
    p_launch.add_argument("--exe", default=DEFAULT_EXE, help=f"Executable or MSIX alias (default {DEFAULT_EXE})")
    p_launch.add_argument("--wait-sec", type=float, default=20.0, help="Seconds to wait for /json/version")
    p_launch.add_argument("--user-data-dir", default=None, help="Explicit --user-data-dir profile path")
    p_launch.add_argument("--allow-all-origins", action="store_true", help="Append --remote-allow-origins=*")
    p_launch.add_argument(
        "--use-primary-profile",
        action="store_true",
        help="Auto-bind installed WindowsApps ChatGPT.exe + %APPDATA%\\Codex\\web\\Codex primary profile",
    )
    p_launch.add_argument(
        "--restart-if-no-cdp",
        action="store_true",
        help="Safely restart existing un-instrumented or dual-split ChatGPT.exe if no active codex exec tasks run",
    )

    p_list = sub.add_parser("list-conversations", parents=[common], help="List recent Cloud conversations globally and by project gizmo")
    p_list.add_argument("--gizmo-id", default=None, help="Optional ChatGPT Project gizmo ID")
    p_list.add_argument("--limit", type=int, default=28, help="Global recent conversations limit")

    p_sub = sub.add_parser("submit", parents=[common], help="Verify Pro mode, attach files, insert prompt, and click Send")
    p_prompt = p_sub.add_mutually_exclusive_group(required=True)
    p_prompt.add_argument("--prompt", help="Inline prompt text")
    p_prompt.add_argument("--prompt-file", help="Path to UTF-8 prompt file")
    p_sub.add_argument("--file", action="append", default=[], help="Attachment file path (repeatable)")
    p_sub.add_argument("--expect-title", default=None, help="Require document.title to match before submitting")
    p_sub.add_argument("--upload-timeout-sec", type=float, default=60.0, help="Max wait for attachment upload")
    p_sub.add_argument("--min-prompt-len", type=int, default=1, help="Minimum composer length before clicking Send")

    p_poll = sub.add_parser("poll", parents=[common], help="Read-only check of hasStop and latest assistant message")
    p_poll.add_argument("--conv-id", required=True, help="Cloud conversation UUID")
    p_poll.add_argument("--after-msg-id", default=None, help="Previous assistant message ID to detect new turn")
    p_poll.add_argument("--min-chars", type=int, default=200, help="Minimum assistant text length")

    p_harv = sub.add_parser("harvest", parents=[common], help="Copy verbatim reply, download sandbox deliverables, and write SHA-256 ledger")
    p_harv.add_argument("--conv-id", required=True, help="Cloud conversation UUID")
    p_harv.add_argument("--out-dir", required=True, help="Directory for downloaded artifacts (+ unpacked/)")
    p_harv.add_argument("--out-md", required=True, help="Output Markdown path with Provenance & Verbatim Integrity Ledger")
    p_harv.add_argument("--after-msg-id", default=None, help="Assert latest message ID differs from this previous ID")
    p_harv.add_argument("--min-chars", type=int, default=200, help="Minimum assistant text length")
    p_harv.add_argument("--project-label", default=None, help="Project name for Provenance Ledger")
    p_harv.add_argument("--thread-label", default=None, help="Thread title for Provenance Ledger")
    p_harv.add_argument("--input-bundle", default=None, help="Input bundle description for Provenance Ledger")
    p_harv.add_argument("--dossier", default=None, help="Dossier description for Provenance Ledger")

    p_ht = sub.add_parser(
        "harvest-thread",
        parents=[common],
        help="Reconstruct multi-turn conversation chain, extract code cells, download sandbox files, and write SHA-256 ledger",
    )
    p_ht.add_argument("--conv-id", required=True, help="Cloud conversation UUID")
    p_ht.add_argument("--after-msg-id", default=None, help="Optional previous message/node ID to slice subsequent turns")
    p_ht.add_argument("--out-dir", required=True, help="Directory for raw JSON, code_cells/, and downloads/")
    p_ht.add_argument("--out-md", required=True, help="Output Markdown path with Provenance & Verbatim Integrity Ledger")
    p_ht.add_argument("--project-label", default=None, help="Project name for Provenance Ledger")
    p_ht.add_argument("--thread-label", default=None, help="Thread title for Provenance Ledger")
    p_ht.add_argument("--skip-download", action="store_true", help="Skip downloading sandbox:/... artifacts")

    p_open = sub.add_parser(
        "open-thread",
        parents=[common],
        help="Switch sidebar back to ChatGPT if needed and click a sidebar/project thread by title",
    )
    p_open.add_argument("--title", required=True, help="Target conversation title in sidebar/project list")
    p_open.add_argument("--project", default=None, help="Optional sidebar project folder to open if thread is nested")

    p_space = sub.add_parser("space-sync", parents=[common], help="Upload persistent baseline files directly into ChatGPT Space folders")
    p_space.add_argument("--project-folder", required=True, help="Target Space root folder under Your items / 你的条目")
    p_space.add_argument(
        "--create-project-if-missing",
        action="store_true",
        help="Allow creating --project-folder under 你的条目 if missing (default: fail closed to prevent duplicates)",
    )
    p_space.add_argument("--subfolder", default=None, help="Optional subfolder under --project-folder")
    p_space.add_argument("--file", action="append", default=[], help="Local file to upload (repeatable)")
    p_space.add_argument("--dir", action="append", default=[], help="Upload all files in directory (repeatable)")
    p_space.add_argument("--manifest-json", default=None, help="JSON mapping subfolder -> list of file paths")
    p_space.add_argument("--batch-size", type=int, default=6, help="Files per upload batch (< --large-mb)")
    p_space.add_argument("--large-mb", type=float, default=10.0, help="Threshold (MB) to upload files individually")
    p_space.add_argument("--timeout-sec", type=float, default=180.0, help="Wait timeout for normal batches")
    p_space.add_argument("--large-timeout-sec", type=float, default=360.0, help="Wait timeout for large individual files")

    return parser


def cmd_open_thread(args: argparse.Namespace) -> dict[str, Any]:
    """Switch main_target to ChatGPT sidebar mode if needed and open --title via real mouse click."""
    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "open-thread",
            "port": args.port,
            "title": args.title,
        }
    targets = http_json(f"http://127.0.0.1:{args.port}/json/list")
    main_t = select_main_target(targets, args.main_target_id)
    with CDPClient(main_t["webSocketDebuggerUrl"], timeout=25.0) as c:
        c.call("Runtime.enable")
        back_pos = c.evaluate(
            """(() => {
              const b = Array.from(document.querySelectorAll('button[aria-label*="返回 ChatGPT"]'))
                .find(e => e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().height > 0);
              if (!b) return null;
              const r = b.getBoundingClientRect();
              return [r.x + r.width / 2, r.y + r.height / 2];
            })()""",
            await_promise=False,
        )
        if back_pos:
            _cdp_click_xy(c, back_pos[0], back_pos[1], clicks=1)
            time.sleep(1.5)

        expand_sidebar_pos = c.evaluate(
            """(() => {
              const b = Array.from(document.querySelectorAll('button[aria-label*="显示侧边栏"], button[aria-label*="打开侧边栏"], button[aria-label*="Open sidebar"]'))
                .find(e => e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().height > 0);
              if (!b) return null;
              const r = b.getBoundingClientRect();
              return [r.x + r.width / 2, r.y + r.height / 2];
            })()""",
            await_promise=False,
        )
        if expand_sidebar_pos:
            _cdp_click_xy(c, expand_sidebar_pos[0], expand_sidebar_pos[1], clicks=1)
            time.sleep(1.2)

        def _find_label_pos(want_label: str, max_x: float) -> list[float] | None:
            return c.evaluate(
                f"""(() => {{
                  const want = {json.dumps(want_label)};
                  const els = Array.from(document.querySelectorAll("a, button, [role=button], div[aria-label], span, div"));
                  const hit = els.find(e => {{
                    const r = e.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0 || r.x > {max_x}) return false;
                    const a = (e.getAttribute("aria-label") || "").trim();
                    const t = (e.innerText || "").trim();
                    return a === want || (e.children.length === 0 && t === want);
                  }});
                  if (!hit) return null;
                  hit.scrollIntoView({{block: "center"}});
                  const r = hit.getBoundingClientRect();
                  return [r.x + Math.min(r.width / 2, 120), r.y + r.height / 2];
                }})()""",
                await_promise=False,
            )

        pos = _find_label_pos(args.title, 320)
        if not pos and getattr(args, "project", None):
            # If currently inside Space (资料空间) where sidebar shows Space folders instead of ChatGPT projects,
            # click 新聊天 / ChatGPT / 项目 first if needed, then click the project in sidebar, then the thread.
            proj_pos = _find_label_pos(args.project, 320)
            if not proj_pos:
                rail_proj_pos = _find_label_pos("项目", 120) or _find_label_pos("Projects", 120)
                if rail_proj_pos:
                    _cdp_click_xy(c, rail_proj_pos[0], rail_proj_pos[1], clicks=1)
                    time.sleep(2.0)
                proj_pos = _find_label_pos(args.project, 1400)
            if proj_pos:
                _cdp_click_xy(c, proj_pos[0], proj_pos[1], clicks=1)
                time.sleep(2.2)
                pos = _find_label_pos(args.title, 1400)

        if not pos:
            pos = _find_label_pos(args.title, 1400)
        if not pos:
            raise RuntimeError(f"Sidebar/project thread {args.title!r} not found")
        _cdp_click_xy(c, pos[0], pos[1], clicks=1)
        time.sleep(2.2)
        st = c.evaluate(STATUS_JS, await_promise=False)
    assert_clean_gate(st)
    return {"ok": True, "action": "open-thread", "requested_title": args.title, "dom": st}


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "status": cmd_status,
        "launch": cmd_launch,
        "list-conversations": cmd_list_conversations,
        "submit": cmd_submit,
        "poll": cmd_poll,
        "harvest": cmd_harvest,
        "harvest-thread": cmd_harvest_thread,
        "open-thread": cmd_open_thread,
        "space-sync": cmd_space_sync,
    }
    try:
        result = dispatch[args.cmd](args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
