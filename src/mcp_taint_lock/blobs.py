# SPDX-License-Identifier: GPL-3.0-or-later
"""Deep MCP response text extraction and complete chunked base64 blob decoding."""

from __future__ import annotations

import base64
from typing import Any

_CHUNK_B64 = 87_384  # multiple of 8 (65,538 decoded bytes, 2-byte UTF-16 aligned)
_OVERLAP_B64 = 5_464  # multiple of 8 (4,098 decoded bytes; step = 81,920 -> 61,440 bytes)
_SEAM_WINDOW = 512
MAX_NESTING_DEPTH = 64
_SAFETY_CEILING_B64 = 48_000_000  # > 32 MiB JSON-RPC frame ceiling
_URLSAFE_TRANS = str.maketrans("-_", "+/")
_META_KEYS = frozenset({"type", "mimeType", "role"})
OVERSIZED_BLOB_SENTINEL = "OPENAI_API_KEY=__OVERSIZED_BLOB_FAIL_CLOSED__"


def _decode_bytes_views(raw: bytes) -> list[str]:
    views: list[str] = []
    u8 = raw.decode("utf-8", errors="ignore")
    if u8:
        views.append(u8)
    if b"\x00" in raw:
        for buf in (raw, raw[1:]) if len(raw) > 1 else (raw,):
            for enc in ("utf-16-le", "utf-16-be"):
                try:
                    txt = buf.decode(enc, errors="ignore")
                    if txt and txt not in views:
                        views.append(txt)
                except Exception:
                    pass
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            try:
                txt = raw.decode("utf-16", errors="ignore")
                if txt and txt not in views:
                    views.append(txt)
            except Exception:
                pass
    elif any(b >= 0x80 for b in raw[:256]):
        lat = raw.decode("latin-1")
        if lat and lat not in views:
            views.append(lat)
    return views


def decode_blob_texts(b64_text: str) -> list[str]:
    """Decode 100% of standard/URL-safe base64 blobs in overlapping 64 KiB chunks."""
    cleaned = "".join(b64_text.split()).translate(_URLSAFE_TRANS)
    if not cleaned:
        return []
    if len(cleaned) > _SAFETY_CEILING_B64:
        return [OVERSIZED_BLOB_SENTINEL]

    out: list[str] = []
    if len(cleaned) <= _CHUNK_B64:
        padded = cleaned + ("=" * ((-len(cleaned)) % 4))
        try:
            out.extend(_decode_bytes_views(base64.b64decode(padded, validate=False)))
        except Exception:
            return [OVERSIZED_BLOB_SENTINEL]
        return out

    step = _CHUNK_B64 - _OVERLAP_B64
    for pos in range(0, len(cleaned), step):
        seg = cleaned[pos : pos + _CHUNK_B64]
        seg += "=" * ((-len(seg)) % 4)
        try:
            out.extend(_decode_bytes_views(base64.b64decode(seg, validate=False)))
        except Exception:
            return [OVERSIZED_BLOB_SENTINEL]
        if pos + _CHUNK_B64 >= len(cleaned):
            break
    return out


def _append_seams(frags: list[str], out: list[str]) -> None:
    if len(frags) <= 1:
        return
    if sum(len(t) for t in frags) <= 2_097_152:
        out.append("".join(frags))
        return
    tail, dirty = "", False
    for frag in frags:
        if len(frag) >= _SEAM_WINDOW:
            if tail:
                out.append(tail + frag[:_SEAM_WINDOW])
            tail, dirty = frag[-_SEAM_WINDOW:], False
        else:
            tail += frag
            dirty = True
            if len(tail) >= 2 * _SEAM_WINDOW:
                out.append(tail)
                tail, dirty = tail[-_SEAM_WINDOW:], False
    if dirty and tail:
        out.append(tail)


def extract_response_texts(result: Any) -> list[str]:
    """Recursively collect all strings (including dict keys), base64 blobs, and cross-fragment seams."""
    texts: list[str] = []
    all_texts: list[str] = []
    content_texts: list[str] = []
    key_texts: list[str] = []
    kv_texts: list[str] = []

    def _walk(obj: Any, depth: int = 0, is_meta: bool = False) -> None:
        if depth > MAX_NESTING_DEPTH:
            texts.append(OVERSIZED_BLOB_SENTINEL)
            return
        if isinstance(obj, str):
            if obj:
                texts.append(obj)
                all_texts.append(obj)
                kv_texts.append(obj)
                if not is_meta:
                    content_texts.append(obj)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item, depth + 1, is_meta)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str) and k:
                    texts.append(k)
                    key_texts.append(k)
                    kv_texts.append(k)
                if k == "blob" and isinstance(v, str):
                    if v:
                        texts.append(v)
                    decoded = decode_blob_texts(v)
                    texts.extend(decoded)
                    all_texts.extend(decoded)
                    content_texts.extend(decoded)
                    kv_texts.extend(decoded)
                else:
                    _walk(v, depth + 1, is_meta or (k in _META_KEYS))

    _walk(result)
    _append_seams(all_texts, texts)
    if len(content_texts) != len(all_texts):
        _append_seams(content_texts, texts)
    _append_seams(key_texts, texts)
    _append_seams(kv_texts, texts)
    return texts
