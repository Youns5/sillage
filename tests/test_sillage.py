import contextlib
import io
import os
import tempfile
import unittest
import zipfile

from sillage import samples
from sillage.analyze import analyze_bytes, score
from sillage.cli import main
from sillage.extractors import jpeg, ooxml, pdf
from sillage.inference import correlate
from sillage.model import Severity, make
from sillage.patterns import scan_text
from sillage.scrub import scrub_bytes

FILES = dict(samples.build_all())


def kinds(report):
    return {(f.kind, f.value) for f in report.findings}


class PatternTests(unittest.TestCase):
    def test_windows_user_path(self):
        f = scan_text(r"saved in C:\Users\jdupont\Documents\x.docx", "t")
        self.assertIn(("username", "jdupont"), {(x.kind, x.value) for x in f})

    def test_generic_accounts_ignored(self):
        self.assertEqual(scan_text(r"C:\Users\Public\Documents", "t"), [])

    def test_unc_not_confused_with_drive_path(self):
        out = {x.kind for x in scan_text(r"C:\\Users\\bob\\file", "t")}
        self.assertNotIn("unc_path", out)

    def test_private_ip_only(self):
        out = {x.value for x in scan_text("10.1.2.3 8.8.8.8 127.0.0.1 10.0.19044.1", "t") if x.kind == "private_ip"}
        self.assertEqual(out, {"10.1.2.3"})

    def test_secrets_are_masked(self):
        token = "ghp_" + "A1b2" * 9
        text = "https://u:hunter2hunter2@git.example/x " + token + " AKIAIOSFODNN7EXAMPLE"
        findings = scan_text(text, "t")
        blob = " ".join(f.value for f in findings)
        for raw in ("hunter2hunter2", token, "AKIAIOSFODNN7EXAMPLE"):
            self.assertNotIn(raw, blob)
        self.assertEqual(sum(1 for f in findings if f.kind == "secret"), 3)


class OoxmlTests(unittest.TestCase):
    def setUp(self):
        self.r = analyze_bytes("contrat.docx", FILES["contrat_fournisseur.docx"])

    def test_metadata_found(self):
        k = kinds(self.r)
        self.assertIn(("author", "Camille Moreau"), k)
        self.assertIn(("last_modified_by", "Hugo Lef\u00e8vre"), k)
        self.assertIn(("comment_author", "Nadia Haddad"), k)
        self.assertIn(("tracked_author", "Hugo Lef\u00e8vre"), k)
        self.assertIn(("username", "cmoreau"), k)
        self.assertIn(("private_ip", "10.20.4.17"), k)

    def test_token_never_printed(self):
        self.assertFalse(any("Zr8mQ2vL9xTt41aB" in f.value for f in self.r.findings))

    def test_login_convention_inferred(self):
        self.assertTrue(any("first initial + last name" in t for t in self.r.inferences))

    def test_not_a_zip(self):
        self.assertIsNotNone(analyze_bytes("x.docx", b"not a zip").error)

    def test_member_count_bomb_refused(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for i in range(ooxml.MAX_MEMBERS + 1):
                z.writestr("f%d" % i, b"")
        r = analyze_bytes("bomb.docx", buf.getvalue())
        self.assertIn("zip bomb", r.error)


class PdfTests(unittest.TestCase):
    def test_pdf(self):
        r = analyze_bytes("a.pdf", FILES["rapport_audit.pdf"])
        k = kinds(r)
        self.assertIn(("author", "Camille Moreau"), k)
        self.assertIn(("author", "Hugo Lef\u00e8vre"), k)
        self.assertIn(("timezone", "UTC+01:00"), k)
        self.assertTrue(any(f.kind == "revision_history" for f in r.findings))

    def test_hex_and_utf16_strings(self):
        self.assertEqual(pdf.decode_string(b"<FEFF00480069>"), "Hi")
        self.assertEqual(pdf.decode_string(b"(a\\(b\\)\\101)"), "a(b)A")

    def test_date_parsing(self):
        self.assertEqual(pdf.parse_date("D:20260302091500+01'00'"), ("2026-03-02 09:15:00", "UTC+01:00"))

    def test_rejects_non_pdf(self):
        self.assertIsNotNone(analyze_bytes("a.pdf", b"hello").error)


class JpegTests(unittest.TestCase):
    def test_exif(self):
        r = analyze_bytes("a.jpg", FILES["IMG_4821.jpg"])
        gps = next(f for f in r.findings if f.kind == "gps")
        lat, lon = [float(x) for x in gps.value.split(",")[:2]]
        self.assertAlmostEqual(lat, 48.810412, places=5)
        self.assertAlmostEqual(lon, 1.959877, places=5)
        self.assertIn(("serial", "F2LXK0QJ9P"), kinds(r))
        self.assertIn(("device", "Apple iPhone 14 Pro"), kinds(r))

    def test_truncated_exif_does_not_crash(self):
        data = FILES["IMG_4821.jpg"]
        for cut in range(0, len(data), 7):
            analyze_bytes("a.jpg", data[:cut])  # must return a report, never raise


class CorrelationTests(unittest.TestCase):
    def test_serial_and_person_link_files(self):
        reports = [analyze_bytes(n, d) for n, d in FILES.items()]
        text = " ".join(correlate(reports))
        self.assertIn("F2LXK0QJ9P", text)
        self.assertIn("cmoreau", text)


class ScrubTests(unittest.TestCase):
    def test_docx_scrub_removes_identity(self):
        before = analyze_bytes("n.docx", FILES["note_direction.docx"])
        out = scrub_bytes("n.docx", FILES["note_direction.docx"])
        after = analyze_bytes("n.docx", out)
        k = {f.kind for f in after.findings}
        self.assertFalse(k & {"author", "last_modified_by", "company", "username", "template"})
        self.assertLess(after.score, before.score)
        zipfile.ZipFile(io.BytesIO(out)).testzip()

    def test_jpeg_scrub_removes_exif(self):
        out = scrub_bytes("a.jpg", FILES["IMG_4821.jpg"])
        self.assertTrue(out.startswith(b"\xff\xd8") and out.endswith(b"\xff\xd9"))
        self.assertEqual(analyze_bytes("a.jpg", out).findings, [])

    def test_pdf_scrub_refused_honestly(self):
        with self.assertRaises(ValueError):
            scrub_bytes("a.pdf", FILES["rapport_audit.pdf"])


class ScoreTests(unittest.TestCase):
    def test_bounds_and_diminishing_returns(self):
        one = score([make("author", "A", "x")])
        many = score([make("author", str(i), "x") for i in range(10)])
        self.assertEqual(one, 12)
        self.assertEqual(many, 18)
        self.assertLessEqual(score([make("gps", str(i), "x") for i in range(9)] + [make("secret", "s", "x"), make("username", "u", "x"), make("unc_path", "p", "x")]), 100)


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(list(argv))
        return code, buf.getvalue()

    def test_fail_on_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            samples.write_all(d)
            code, _ = self.run_cli("scan", d, "--fail-on", "high", "--no-color")
            self.assertEqual(code, 1)
            code, out = self.run_cli("scan", os.path.join(d, "note_direction.docx"), "--fail-on", "high", "-f", "json")
            self.assertEqual(code, 1)  # the Template path leaks an account name (HIGH)
            self.assertIn('"tool": "sillage"', out)

    def test_clean_file_passes_after_scrub(self):
        with tempfile.TemporaryDirectory() as d:
            samples.write_all(d)
            src = os.path.join(d, "note_direction.docx")
            code, _ = self.run_cli("scrub", src)
            self.assertEqual(code, 0)
            code, _ = self.run_cli("scan", os.path.join(d, "note_direction.clean.docx"), "--fail-on", "medium")
            self.assertEqual(code, 0)

    def test_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            samples.write_all(d)
            src = os.path.join(d, "note_direction.docx")
            code, _ = self.run_cli("scrub", src, "-o", src)
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
