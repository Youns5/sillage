"""Remove what can be removed safely, then tell the truth about what remains."""

from __future__ import annotations

import io
import os
import re
import struct
import zipfile
from typing import Callable

from .extractors import jpeg, ooxml

_EMPTY_CUSTOM = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
                 'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>')


def _blank(xml: str, tag: str, value: str = "") -> str:
    return re.sub(r"(<%s(?:\s[^>]*)?>).*?(</%s>)" % (re.escape(tag), re.escape(tag)),
                  lambda m: m.group(1) + value + m.group(2), xml, flags=re.S)


def _scrub_core(xml: str) -> str:
    for tag in ("dc:creator", "cp:lastModifiedBy", "dc:title", "dc:subject", "cp:keywords", "dc:description",
                "cp:category", "cp:lastPrinted"):
        xml = _blank(xml, tag)
    for tag in ("dcterms:created", "dcterms:modified"):
        xml = _blank(xml, tag, "1980-01-01T00:00:00Z")
    return _blank(xml, "cp:revision", "1")


def _scrub_app(xml: str) -> str:
    for tag in ("Company", "Manager", "Template", "HyperlinkBase"):
        xml = _blank(xml, tag)
    return _blank(xml, "TotalTime", "0")


def _scrub_authors(xml: str) -> str:
    xml = re.sub(r'(w:author=")[^"]*(")', r"\g<1>Author\g<2>", xml)
    xml = re.sub(r'(w:initials=")[^"]*(")', r"\g<1>A\g<2>", xml)
    xml = re.sub(r"(<author>).*?(</author>)", r"\g<1>Author\g<2>", xml, flags=re.S)
    return re.sub(r'(<p:cmAuthor\b[^>]*\b(?:name|initials)=")[^"]*(")', r"\g<1>Author\g<2>", xml)


def scrub_ooxml(data: bytes) -> bytes:
    src = ooxml.open_archive(data)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            raw = src.read(name) if info.file_size <= ooxml.MAX_MEMBER else None
            if raw is None:
                raise ValueError("member %s exceeds size limit" % name)
            if name == "docProps/core.xml":
                raw = _scrub_core(raw.decode("utf-8", "replace")).encode("utf-8")
            elif name == "docProps/app.xml":
                raw = _scrub_app(raw.decode("utf-8", "replace")).encode("utf-8")
            elif name == "docProps/custom.xml":
                raw = _EMPTY_CUSTOM.encode("utf-8")
            elif (name.startswith("word/") and name.endswith(".xml")) or re.match(r"xl/comments\d*\.xml$", name) \
                    or name == "ppt/commentAuthors.xml":
                raw = _scrub_authors(raw.decode("utf-8", "replace")).encode("utf-8")
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))  # zip entry times leak too
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = info.external_attr
            dst.writestr(zi, raw)
    return buf.getvalue()


def scrub_jpeg(data: bytes) -> bytes:
    segs, tail = jpeg.split_jpeg(data)
    keep = [data[s:e] for marker, s, e in segs if marker in (0xE0, 0xE2) or not (0xE0 <= marker <= 0xEF or marker == 0xFE)]
    return data[:2] + b"".join(keep) + data[tail:]


def scrub_pdf(_: bytes) -> bytes:
    raise ValueError("PDF scrubbing is not supported: incremental updates keep old data alive. "
                     "Re-print to a fresh file (e.g. `qpdf --empty --pages in.pdf -- out.pdf`, then clear Info/XMP) and re-scan with sillage.")


_SCRUBBERS = {".docx": scrub_ooxml, ".docm": scrub_ooxml, ".dotx": scrub_ooxml, ".xlsx": scrub_ooxml,
              ".xlsm": scrub_ooxml, ".pptx": scrub_ooxml, ".pptm": scrub_ooxml,
              ".jpg": scrub_jpeg, ".jpeg": scrub_jpeg, ".pdf": scrub_pdf}  # type: dict


def scrub_bytes(name: str, data: bytes) -> bytes:
    ext = os.path.splitext(name)[1].lower()
    fn = _SCRUBBERS.get(ext)
    if fn is None:
        raise ValueError("unsupported file type %r" % ext)
    return fn(data)
