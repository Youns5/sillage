"""DOCX / XLSX / PPTX (and macro/template variants).

XML is read with targeted regular expressions rather than a full parser: a
security tool should not hand attacker-controlled XML to an entity-expanding
parser. Archive limits guard against zip bombs.
"""

from __future__ import annotations

import html
import io
import re
import zipfile
from typing import List, Tuple

from ..model import Finding, make

MAX_MEMBERS = 5000
MAX_TOTAL = 300 * 2**20
MAX_MEMBER = 32 * 2**20

Blobs = List[Tuple[str, str]]


def open_archive(data: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("not a valid Office Open XML container") from exc
    infos = zf.infolist()
    if len(infos) > MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_TOTAL:
        raise ValueError("archive refused: too many members or too large once expanded (possible zip bomb)")
    return zf


def read_member(zf: zipfile.ZipFile, name: str) -> str:
    with zf.open(name) as fh:
        raw = fh.read(MAX_MEMBER + 1)
    if len(raw) > MAX_MEMBER:
        raise ValueError("member %s exceeds size limit" % name)
    return raw.decode("utf-8", "replace")


def _tag(xml: str, name: str) -> str:
    m = re.search(r"<%s(?:\s[^>]*)?>(.*?)</%s>" % (re.escape(name), re.escape(name)), xml, re.S)
    return html.unescape(m.group(1)).strip() if m else ""


def _iso(value: str) -> str:
    return value.replace("T", " ").rstrip("Z").strip()


def extract(data: bytes) -> Tuple[List[Finding], Blobs]:
    zf = open_archive(data)
    names = [i.filename for i in zf.infolist()]
    findings: List[Finding] = []
    blobs: Blobs = []

    if "docProps/core.xml" in names:
        x = read_member(zf, "docProps/core.xml")
        for tag, kind in (("dc:creator", "author"), ("cp:lastModifiedBy", "last_modified_by"),
                          ("dc:title", "doc_title"), ("dc:subject", "doc_title"), ("cp:keywords", "doc_title"),
                          ("dcterms:created", "created"), ("dcterms:modified", "modified")):
            v = _tag(x, tag)
            if v:
                findings.append(make(kind, _iso(v) if kind in ("created", "modified") else v, "docProps/core.xml (%s)" % tag))

    if "docProps/app.xml" in names:
        x = read_member(zf, "docProps/app.xml")
        app, ver = _tag(x, "Application"), _tag(x, "AppVersion")
        if app:
            findings.append(make("software", (app + " " + ver).strip(), "docProps/app.xml"))
        for tag, kind in (("Company", "company"), ("Manager", "manager"), ("Template", "template")):
            v = _tag(x, tag)
            if v:
                findings.append(make(kind, v, "docProps/app.xml (%s)" % tag))

    if "docProps/custom.xml" in names:
        x = read_member(zf, "docProps/custom.xml")
        for m in list(re.finditer(r"<property\b[^>]*\bname=\"([^\"]*)\"[^>]*>(.*?)</property>", x, re.S))[:50]:
            val = html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
            entry = "%s = %s" % (html.unescape(m.group(1)), val)
            findings.append(make("custom_property", entry, "docProps/custom.xml"))
            blobs.append(("docProps/custom.xml", entry))

    seen = set()
    for name in names:
        if name.startswith("word/") and name.endswith(".xml"):
            x = read_member(zf, name)
            for m in re.finditer(r"<w:(ins|del|moveFrom|moveTo|comment)\b[^>]*\bw:author=\"([^\"]*)\"", x):
                who = html.unescape(m.group(2)).strip()
                kind = "comment_author" if m.group(1) == "comment" else "tracked_author"
                if who and (kind, who) not in seen:
                    seen.add((kind, who))
                    findings.append(make(kind, who, name))
            if re.match(r"word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$", name):
                text = " ".join(html.unescape(t) for t in re.findall(r"<w:t(?:\s[^>]*)?>(.*?)</w:t>", x, re.S))
                blobs.append((name + " (text)", text))
        elif re.match(r"xl/comments\d*\.xml$", name):
            for who in re.findall(r"<author>(.*?)</author>", read_member(zf, name), re.S):
                who = html.unescape(who).strip()
                if who and ("comment_author", who) not in seen:
                    seen.add(("comment_author", who))
                    findings.append(make("comment_author", who, name))
        elif name == "xl/sharedStrings.xml":
            x = read_member(zf, name)
            blobs.append((name + " (text)", " ".join(html.unescape(t) for t in re.findall(r"<t(?:\s[^>]*)?>(.*?)</t>", x, re.S))))
        elif name == "ppt/commentAuthors.xml":
            for who in re.findall(r"<p:cmAuthor\b[^>]*\bname=\"([^\"]*)\"", read_member(zf, name)):
                who = html.unescape(who).strip()
                if who and ("comment_author", who) not in seen:
                    seen.add(("comment_author", who))
                    findings.append(make("comment_author", who, name))
        elif re.match(r"ppt/slides/slide\d+\.xml$", name):
            x = read_member(zf, name)
            blobs.append((name + " (text)", " ".join(html.unescape(t) for t in re.findall(r"<a:t(?:\s[^>]*)?>(.*?)</a:t>", x, re.S))))

        if name.endswith(".rels"):
            for rel in re.findall(r"<Relationship\b[^>]*>", read_member(zf, name)):
                if "TargetMode=\"External\"" not in rel:
                    continue
                m = re.search(r"\bTarget=\"([^\"]*)\"", rel)
                if not m:
                    continue
                target = html.unescape(m.group(1))
                blobs.append((name, target))
                if re.match(r"(?i)(file:|\\\\|[a-z]:\\|/)", target):
                    findings.append(make("external_target", target, name))

    return findings, blobs
