"""JPEG: EXIF (hand-written TIFF reader) and XMP."""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Optional, Tuple

from ..model import Finding, make

_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
_EXIF_HDR = b"Exif\x00\x00"
_XMP_HDR = b"http://ns.adobe.com/xap/1.0/\x00"


def split_jpeg(data: bytes) -> Tuple[List[Tuple[int, int, int]], int]:
    """Return ([(marker, start, end)], index where image data begins)."""
    if data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG (missing SOI marker)")
    segs: List[Tuple[int, int, int]] = []
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF:
            break
        marker = data[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if marker in (0xD9, 0xDA):
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        length = struct.unpack(">H", data[i + 2:i + 4])[0]
        if length < 2:
            break
        segs.append((marker, i, i + 2 + length))
        i += 2 + length
    return segs, i


def _value(buf: bytes, e: str, p: int, typ: int, cnt: int):
    size = _SIZES.get(typ)
    if size is None or cnt < 0:
        return None
    total = size * cnt
    if total > 65536:
        return None
    if total <= 4:
        raw = buf[p + 8:p + 8 + total]
    else:
        off = struct.unpack(e + "I", buf[p + 8:p + 12])[0]
        raw = buf[off:off + total]
        if len(raw) < total:
            return None
    if typ == 2:
        return raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
    if typ in (1, 7):
        return bytes(raw)
    if typ == 3:
        vals = struct.unpack(e + "%dH" % cnt, raw)
    elif typ == 4:
        vals = struct.unpack(e + "%dI" % cnt, raw)
    elif typ == 9:
        vals = struct.unpack(e + "%di" % cnt, raw)
    elif typ == 5 or typ == 10:
        fmt = "I" if typ == 5 else "i"
        pairs = struct.unpack(e + "%d%s" % (2 * cnt, fmt), raw)
        vals = tuple(a / b if b else 0.0 for a, b in zip(pairs[0::2], pairs[1::2]))
    else:
        return None
    return vals[0] if cnt == 1 else vals


def parse_tiff(buf: bytes) -> Dict[Tuple[str, int], object]:
    e = {b"II": "<", b"MM": ">"}.get(buf[:2])
    if not e or len(buf) < 8 or struct.unpack(e + "H", buf[2:4])[0] != 42:
        return {}
    tags: Dict[Tuple[str, int], object] = {}

    def read_ifd(off: int, ns: str, depth: int = 0) -> None:
        if depth > 2 or off < 8 or off + 2 > len(buf):
            return
        n = struct.unpack(e + "H", buf[off:off + 2])[0]
        for i in range(min(n, 512)):
            p = off + 2 + 12 * i
            if p + 12 > len(buf):
                break
            tag, typ, cnt = struct.unpack(e + "HHI", buf[p:p + 8])
            val = _value(buf, e, p, typ, cnt)
            if val is None:
                continue
            tags[(ns, tag)] = val
            if ns == "ifd0" and tag in (0x8769, 0x8825) and isinstance(val, int):
                read_ifd(val, "exif" if tag == 0x8769 else "gps", depth + 1)

    read_ifd(struct.unpack(e + "I", buf[4:8])[0], "ifd0")
    return tags


def _dms(v, ref) -> Optional[float]:
    if not isinstance(v, tuple) or len(v) < 3:
        return None
    deg = v[0] + v[1] / 60.0 + v[2] / 3600.0
    return -deg if ref in ("S", "W") else deg


def _exif_date(s: str) -> str:
    m = re.match(r"(\d{4}):(\d{2}):(\d{2}) (\d{2}:\d{2}:\d{2})", s)
    return "%s-%s-%s %s" % m.groups() if m else s


def extract(data: bytes) -> Tuple[List[Finding], List[Tuple[str, str]]]:
    segs, _ = split_jpeg(data)
    findings: List[Finding] = []
    blobs: List[Tuple[str, str]] = []

    for marker, start, end in segs:
        payload = data[start + 4:end]
        if marker == 0xE1 and payload.startswith(_EXIF_HDR):
            _from_exif(parse_tiff(payload[len(_EXIF_HDR):]), findings, blobs)
        elif marker == 0xE1 and payload.startswith(_XMP_HDR):
            x = payload[len(_XMP_HDR):].decode("utf-8", "replace")
            for pat, kind in ((r"<xmp:CreatorTool>([^<]+)<", "software"),
                              (r"<dc:creator>\s*<rdf:Seq>\s*<rdf:li[^>]*>([^<]+)<", "author"),
                              (r"aux:SerialNumber[=>]\"?([^\"<]+)", "serial")):
                for v in re.findall(pat, x):
                    findings.append(make(kind, v.strip(), "XMP packet"))
    return findings, blobs


def _from_exif(t: Dict[Tuple[str, int], object], out: List[Finding], blobs: List[Tuple[str, str]]) -> None:
    def s(ns: str, tag: int) -> str:
        v = t.get((ns, tag))
        return v if isinstance(v, str) else ""

    make_, model = s("ifd0", 0x010F), s("ifd0", 0x0110)
    if make_ or model:
        dev = model if model.lower().startswith(make_.lower()) else (make_ + " " + model).strip()
        out.append(make("device", dev, "EXIF Make/Model"))
    if s("exif", 0xA434):
        out.append(make("device", "Lens: " + s("exif", 0xA434), "EXIF LensModel"))
    sw = s("ifd0", 0x0131)
    if sw:
        out.append(make("software", ("firmware / OS " + sw) if re.match(r"^[\d.]+$", sw) else sw, "EXIF Software"))
    for tag, label in ((0x013B, "Artist"), (0x8298, "Copyright")):
        if s("ifd0", tag):
            out.append(make("author", s("ifd0", tag), "EXIF " + label))
    xp = t.get(("ifd0", 0x9C9D))
    if isinstance(xp, bytes) and xp:
        out.append(make("author", xp.decode("utf-16-le", "replace").rstrip("\x00"), "EXIF XPAuthor"))
    if s("exif", 0xA430):
        out.append(make("camera_owner", s("exif", 0xA430), "EXIF CameraOwnerName"))
    for tag, label in ((0xA431, "BodySerialNumber"), (0xA435, "LensSerialNumber"), (0xA420, "ImageUniqueID")):
        if s("exif", tag):
            out.append(make("serial", s("exif", tag), "EXIF " + label))
    if s("exif", 0x9003):
        out.append(make("created", _exif_date(s("exif", 0x9003)), "EXIF DateTimeOriginal"))
    if s("ifd0", 0x0132):
        out.append(make("modified", _exif_date(s("ifd0", 0x0132)), "EXIF DateTime"))
    off = s("exif", 0x9011) or s("exif", 0x9010)
    if re.match(r"[+-]\d{2}:\d{2}$", off):
        out.append(make("timezone", "UTC" + off, "EXIF OffsetTime"))
    uc = t.get(("exif", 0x9286))
    if isinstance(uc, bytes) and len(uc) > 8:
        comment = uc[8:].decode("utf-8", "replace").replace("\x00", "").strip()
        if comment:
            entry = "UserComment = " + comment
            out.append(make("custom_property", entry, "EXIF UserComment"))
            blobs.append(("EXIF UserComment", comment))

    lat = _dms(t.get(("gps", 2)), t.get(("gps", 1)))
    lon = _dms(t.get(("gps", 4)), t.get(("gps", 3)))
    if lat is not None and lon is not None:
        alt = t.get(("gps", 6))
        extra = ", altitude %.0f m" % alt if isinstance(alt, float) else ""
        out.append(make("gps", "%.6f, %.6f%s" % (lat, lon, extra), "EXIF GPS IFD"))
