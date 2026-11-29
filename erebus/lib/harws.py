"""WebSocket frames in a HAR — the channel a plain HAR reader misses.

Chrome DevTools records WebSocket traffic under a non-standard ``_webSocketMessages``
array on the HAR entry (Firefox uses ``_resourceType`` + the same array), one object
per frame: ``{type: "send"|"receive", opcode, time, data}``. Standard HAR tooling only
reads ``response.content``, so for a WS-heavy app (trading, chat, live quotes) the real
API traffic — and any token riding in it — is invisible. This pulls those frames out.

Pure and stdlib-only. ``ws_frames`` normalises an entry's frames; ``is_websocket`` spots
a WS entry; ``message_keys`` extracts the *structural* top-level JSON field names seen
across frames (an app's API method surface, e.g. ``authorize``/``balance``/``proposal``)
— names only, never values, so it stays secret-free like the rest of the HAR importer.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

# DevTools caps very large frames; data may be truncated but is still worth scanning.
_FRAME_KEYS = ("_webSocketMessages", "_webSocketFrames")


def ws_frames(entry: Any) -> list[dict[str, Any]]:
    """Normalise an entry's WebSocket frames to ``{direction, opcode, text}`` dicts.
    ``direction`` is 'send' (client→server) or 'receive'; unknown types pass through."""
    if not isinstance(entry, dict):
        return []
    raw: Any = None
    for key in _FRAME_KEYS:
        if isinstance(entry.get(key), list):
            raw = entry[key]
            break
    if raw is None:
        return []
    out: list[dict[str, Any]] = []
    for f in raw:
        if not isinstance(f, dict):
            continue
        kind = str(f.get("type") or f.get("direction") or "").lower()
        direction = "send" if kind in ("send", "outgoing", "sent") else \
            ("receive" if kind in ("receive", "incoming", "received") else (kind or "frame"))
        out.append({
            "direction": direction,
            "opcode": f.get("opcode"),
            "text": str(f.get("data") if f.get("data") is not None else ""),
        })
    return out


def is_websocket(entry: Any) -> bool:
    """True when the entry is a WebSocket exchange (ws/wss URL, or it carries frames)."""
    if not isinstance(entry, dict):
        return False
    url = str((entry.get("request") or {}).get("url") or "")
    if urlsplit(url).scheme.lower() in ("ws", "wss"):
        return True
    return bool(ws_frames(entry))


def message_keys(frames: list[dict[str, Any]], cap: int = 40) -> list[str]:
    """Distinct top-level JSON field names across frames — the app's message surface.
    Structural only: field *names*, never any value, so nothing sensitive is kept."""
    keys: set[str] = set()
    for f in frames:
        text = f.get("text") or ""
        if not text or text[:1] not in ("{", "["):
            continue
        try:
            obj = json.loads(text)
        except (TypeError, ValueError):
            continue
        for item in (obj if isinstance(obj, list) else [obj]):
            if isinstance(item, dict):
                keys.update(str(k) for k in item.keys())
        if len(keys) >= cap:
            break
    return sorted(keys)[:cap]
