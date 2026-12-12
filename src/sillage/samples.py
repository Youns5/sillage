"""Fictional sample files for `sillage demo` and the tests.

Everything here is invented: people, company, hosts and tokens do not exist.
The files are structurally minimal - enough for Sillage's parsers, not meant
to be opened in an office suite.
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
from typing import List, Tuple
from xml.sax.saxutils import escape as esc


def make_docx(*, author: str, editor: str, company: str, template: str, created: str, modified: str,
              body: str, tracked_by: str = "", comment_by: str = "", unc_template: str = "") -> bytes:
    ns_cp = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    parts = {
        "[Content_Types].xml": '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "_rels/.rels": '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>',
        "docProps/core.xml": (
            '<?xml version="1.0"?><cp:coreProperties xmlns:cp="%s" xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            "<dc:title>%s</dc:title><dc:creator>%s</dc:creator><cp:lastModifiedBy>%s</cp:lastModifiedBy>"
            '<dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified></cp:coreProperties>'
            % (ns_cp, esc("Document de travail"), esc(author), esc(editor), created, modified)),
        "docProps/app.xml": (
            '<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
            "<Template>%s</Template><TotalTime>412</TotalTime><Application>Microsoft Office Word</Application>"
            "<Company>%s</Company><AppVersion>16.0000</AppVersion></Properties>" % (esc(template), esc(company))),
        "word/document.xml": (
            '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p>'
            "<w:r><w:t>%s</w:t></w:r>%s</w:p></w:body></w:document>" % (
                esc(body), ('<w:ins w:id="1" w:author="%s"><w:r><w:t>ajout</w:t></w:r></w:ins>' % esc(tracked_by)) if tracked_by else "")),
    }
    if comment_by:
        parts["word/comments.xml"] = ('<?xml version="1.0"?><w:comments xmlns:w="x"><w:comment w:id="0" w:author="%s" w:initials="X">'
                                      "<w:p><w:r><w:t>a revoir</w:t></w:r></w:p></w:comment></w:comments>" % esc(comment_by))
    if unc_template:
        parts["word/_rels/document.xml.rels"] = (
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            'Target="%s" TargetMode="External"/></Relationships>' % esc(unc_template))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in parts.items():
            z.writestr(name, content)
    return buf.getvalue()


# --- EXIF writer -----------------------------------------------------------

def _ascii(tag: int, s: str):
    b = s.encode("utf-8") + b"\x00"
    return (tag, 2, len(b), b)


def _long(tag: int, v: int):
    return (tag, 4, 1, struct.pack("<I", v))


def _rats(tag: int, pairs):
    return (tag, 5, len(pairs), b"".join(struct.pack("<II", n, d) for n, d in pairs))


def _ifd(entries, start: int) -> bytes:
    n = len(entries)
    size = 2 + 12 * n + 4
    body, tail = b"", b""
    for tag, typ, count, data in sorted(entries, key=lambda e: e[0]):
        if len(data) <= 4:
            val = data.ljust(4, b"\x00")
        else:
            val = struct.pack("<I", start + size + len(tail))
            tail += data + (b"\x00" if len(data) % 2 else b"")
        body += struct.pack("<HHI", tag, typ, count) + val
    return struct.pack("<H", n) + body + struct.pack("<I", 0) + tail


def _dms(value: float):
    v = abs(value)
    d = int(v)
    m = int((v - d) * 60)
    s = ((v - d) * 60 - m) * 60
    return [(d, 1), (m, 1), (int(round(s * 10000)), 10000)]


def make_jpeg(*, make: str, model: str, software: str, owner: str, serial: str, taken: str, offset: str,
              lat: float, lon: float, alt_m: int) -> bytes:
    ifd0 = [_ascii(0x010F, make), _ascii(0x0110, model), _ascii(0x0131, software), _ascii(0x0132, taken)]
    exif = [_ascii(0x9003, taken), _ascii(0x9011, offset), _ascii(0xA430, owner), _ascii(0xA431, serial)]
    gps = [_ascii(1, "N" if lat >= 0 else "S"), _rats(2, _dms(lat)), _ascii(3, "E" if lon >= 0 else "W"),
           _rats(4, _dms(lon)), (5, 1, 1, b"\x00"), _rats(6, [(alt_m, 1)])]

    def head(pe: int, pg: int) -> bytes:
        return _ifd(ifd0 + [_long(0x8769, pe), _long(0x8825, pg)], 8)

    pe = 8 + len(head(0, 0))
    e = _ifd(exif, pe)
    pg = pe + len(e)
    tiff = b"II*\x00" + struct.pack("<I", 8) + head(pe, pg) + e + _ifd(gps, pg)
    app1 = b"Exif\x00\x00" + tiff
    return (b"\xff\xd8"
            + b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
            + b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00" + b"\x00" + b"\xff\xd9")


def make_pdf() -> bytes:
    xmp = (b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
           b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description>'
           b"<dc:creator><rdf:Seq><rdf:li>Camille Moreau</rdf:li></rdf:Seq></dc:creator>"
           + "<xmp:CreatorTool>Microsoft\u00ae Word 2016</xmp:CreatorTool>".encode("utf-8")
           + b'</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>')
    first = (b"%PDF-1.5\n1 0 obj<</Type/Catalog>>endobj\n"
             b"2 0 obj<</Author(Camille Moreau)/Creator(Microsoft\\256 Word 2016)/Producer(Microsoft\\256 Word 2016)"
             b"/Title(Rapport d'audit interne)/CreationDate(D:20260302091500+01'00')/ModDate(D:20260302091500+01'00')>>endobj\n"
             b"3 0 obj<</Type/Metadata>>stream\n" + xmp + b"\nendstream endobj\n"
             b"trailer<</Root 1 0 R/Info 2 0 R>>\n%%EOF\n")
    second = (b"4 0 obj<</Author(Hugo Lef\xe8vre)/ModDate(D:20260305182200+01'00')>>endobj\n"
              b"trailer<</Root 1 0 R/Info 4 0 R/Prev 0>>\n%%EOF\n")
    return first + second


def build_all() -> List[Tuple[str, bytes]]:
    """The five demo files. Two share a login, two share a camera body, three share a person."""
    template = "C:\\Users\\cmoreau\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm"
    contract = make_docx(
        author="Camille Moreau", editor="Hugo Lef\u00e8vre", company="Atelier Vernet SAS", template=template,
        created="2026-02-11T08:12:44Z", modified="2026-03-04T17:40:09Z", tracked_by="Hugo Lef\u00e8vre", comment_by="Nadia Haddad",
        unc_template="file:///\\\\FS-PAR02\\Direction\\Contrats\\modele_fournisseur.dotx",
        body=("Annexe technique. Depot : \\\\FS-PAR02\\Direction\\Contrats\\2026 - export automatique : "
              "https://api.vernet.internal/v1/export?token=Zr8mQ2vL9xTt41aB - serveur de secours 10.20.4.17 - "
              "contact : c.moreau@vernet-atelier.example"))
    note = make_docx(
        author="Camille Moreau", editor="Camille Moreau", company="Atelier Vernet SAS", template=template,
        created="2026-04-02T09:03:11Z", modified="2026-04-02T11:25:40Z", body="Note de direction - ordre du jour du comit\u00e9.")
    photo_a = make_jpeg(make="Apple", model="iPhone 14 Pro", software="17.4.1", owner="Camille Moreau", serial="F2LXK0QJ9P",
                        taken="2026-03-14 08:12:44", offset="+01:00", lat=48.810412, lon=1.959877, alt_m=164)
    photo_b = make_jpeg(make="Apple", model="iPhone 14 Pro", software="17.4.1", owner="Camille Moreau", serial="F2LXK0QJ9P",
                        taken="2026-03-21 19:47:02", offset="+01:00", lat=48.866667, lon=2.333333, alt_m=35)
    return [("contrat_fournisseur.docx", contract), ("note_direction.docx", note), ("rapport_audit.pdf", make_pdf()),
            ("IMG_4821.jpg", photo_a), ("IMG_4822.jpg", photo_b)]


def write_all(directory: str) -> List[str]:
    os.makedirs(directory, exist_ok=True)
    paths = []
    for name, data in build_all():
        p = os.path.join(directory, name)
        with open(p, "wb") as fh:
            fh.write(data)
        paths.append(p)
    return paths
