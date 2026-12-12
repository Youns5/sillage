"""PDF: Info dictionary, XMP packet and incremental-update detection.

Only the raw file is inspected (no decompression, no rendering). Metadata kept
inside compressed object streams is out of scope and documented as such.
"""

from __future__ import annotations

import html
import re
from typing import List, Tuple

from ..model import Finding, make

_STR = rb"(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)"
_KEYS = {
    b"Author": "author", b"Creator": "software", b"Producer": "software",
    b"Title": "doc_title", b"Subject": "doc_title", b"Keywords": "doc_title",
    b"CreationDate": "created", b"ModDate": "modified",
}
_ESC = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\",
        b"\r\n": b"", b"\r": b"", b"\n": b""}


def _unescape(raw: bytes) -> bytes:
    def rep(m: "re.Match[bytes]") -> bytes:
        g = m.group(1)
        if g[:1] in b"01234567":
            return bytes([int(g, 8) & 0xFF])
        return _ESC[g]
    return re.sub(rb"\\([0-7]{1,3}|[nrtbf()\\]|\r\n|\r|\n)", rep, raw)


def decode_string(tok: bytes) -> str:
    if tok[:1] == b"<":
        digits = re.sub(rb"\s", b"", tok[1:-1])
        if len(digits) % 2:
            digits += b"0"
        raw = bytes.fromhex(digits.decode("ascii"))
    else:
        raw = _unescape(tok[1:-1])
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    return raw.decode("latin-1")


def parse_date(value: str) -> Tuple[str, str]:
    """'D:20260302091500+01'00'' -> ('2026-03-02 09:15:00', 'UTC+01:00')."""
    m = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Z+-])?(?:(\d{2})'?(\d{2})?'?)?", value)
    if not m:
        return value, ""
    y, mo, d, h, mi, s = (m.group(i) or ("01" if i in (2, 3) else "00") for i in range(1, 7))
    tz = ""
    if m.group(7) in ("+", "-"):
        tz = "UTC%s%s:%s" % (m.group(7), m.group(8) or "00", m.group(9) or "00")
    return "%s-%s-%s %s:%s:%s" % (y, mo, d, h, mi, s), tz


def extract(data: bytes) -> Tuple[List[Finding], List[Tuple[str, str]]]:
    if not data.lstrip()[:5] == b"%PDF-":
        raise ValueError("not a PDF (missing %PDF- header)")
    findings: List[Finding] = []
    blobs: List[Tuple[str, str]] = []
    seen = set()
    counts = {}
    zones = set()

    for m in re.finditer(rb"/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate|ModDate)\s*" + _STR, data):
        key = m.group(1)
        try:
            val = decode_string(m.group(2)).strip()
        except ValueError:
            continue
        if not val or (key, val) in seen or counts.get(key, 0) >= 5:
            continue
        seen.add((key, val))
        counts[key] = counts.get(key, 0) + 1
        kind = _KEYS[key]
        src = "Info /%s" % key.decode()
        if kind in ("created", "modified"):
            val, tz = parse_date(val)
            if tz:
                zones.add((tz, src))
        findings.append(make(kind, val, src))
        blobs.append((src, val))

    xmp = re.search(rb"<\?xpacket begin.*?<\?xpacket end", data, re.S)
    if xmp:
        x = xmp.group().decode("utf-8", "replace")
        for pat, kind in ((r"<xmp:CreatorTool>([^<]+)</xmp:CreatorTool>", "software"),
                          (r"<pdf:Producer>([^<]+)</pdf:Producer>", "software"),
                          (r"<dc:creator>\s*<rdf:Seq>\s*<rdf:li[^>]*>([^<]+)</rdf:li>", "author")):
            for v in re.findall(pat, x):
                v = html.unescape(v).strip()
                if v and (kind, v) not in {(f.kind, f.value) for f in findings}:
                    findings.append(make(kind, v, "XMP packet"))

    for tz, src in sorted(zones):
        findings.append(make("timezone", tz, src))

    eofs = data.count(b"%%EOF")
    linearized = b"/Linearized" in data[:2048]
    if eofs > (2 if linearized else 1):
        findings.append(make("revision_history", "%d saved revisions (incremental updates)" % eofs,
                             "file structure (%EOF markers)"))
    return findings, blobs
