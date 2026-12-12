"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from typing import List, Optional, Sequence

from . import __version__, samples
from .analyze import analyze_bytes, analyze_path, supported, verdict
from .inference import correlate
from .model import Report, Severity
from .render import Palette, render_json, render_markdown, render_text
from .scrub import scrub_bytes


def _collect(paths: Sequence[str]) -> List[str]:
    files: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p, followlinks=False):
                dirs.sort()
                files += [os.path.join(root, n) for n in sorted(names) if supported(n)]
        else:
            files.append(p)
    return files


def _color(args: argparse.Namespace) -> bool:
    return not args.no_color and sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def cmd_scan(args: argparse.Namespace) -> int:
    files = _collect(args.paths)
    if not files:
        print("sillage: nothing to analyse (supported: docx xlsx pptx pdf jpg)", file=sys.stderr)
        return 2
    reports = [analyze_path(f) for f in files]
    return _emit(reports, args)


def _emit(reports: List[Report], args: argparse.Namespace) -> int:
    min_sev = Severity.parse(args.min_severity)
    corr = correlate(reports)
    if args.format == "json":
        sys.stdout.write(render_json(reports, corr, min_sev))
    elif args.format == "md":
        sys.stdout.write(render_markdown(reports, corr, min_sev))
    else:
        sys.stdout.write(render_text(reports, corr, Palette(_color(args)), min_sev, getattr(args, "verbose", False)))
    if any(r.error for r in reports):
        return 2
    if args.fail_on:
        threshold = Severity.parse(args.fail_on)
        if any(f.severity >= threshold for r in reports for f in r.findings):
            return 1
    return 0


def cmd_scrub(args: argparse.Namespace) -> int:
    src = args.input
    root, ext = os.path.splitext(src)
    dst = args.output or root + ".clean" + ext
    if os.path.abspath(dst) == os.path.abspath(src):
        print("sillage: refusing to overwrite the input file", file=sys.stderr)
        return 2
    try:
        with open(src, "rb") as fh:
            data = fh.read()
        before = analyze_bytes(src, data)
        out = scrub_bytes(src, data)
    except (OSError, ValueError) as exc:
        print("sillage: %s" % exc, file=sys.stderr)
        return 2
    with open(dst, "wb") as fh:
        fh.write(out)
    after = analyze_bytes(dst, out)
    print("wrote %s" % dst)
    print("exposure %d -> %d  (%s -> %s)" % (before.score, after.score, verdict(before.score), verdict(after.score)))
    left = [f for f in after.findings if f.severity >= Severity.LOW]
    if left:
        print("\nstill present - these live in the content or structure, not in metadata; review by hand:")
        for f in left:
            print("  %-6s %-17s %s" % (f.severity.name, f.label, f.value[:70]))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    directory = args.out or tempfile.mkdtemp(prefix="sillage-demo-")
    paths = samples.write_all(directory)
    print("fictional sample files written to %s\n" % directory)
    code = cmd_scan(argparse.Namespace(paths=paths, format="text", min_severity="low", fail_on=None, no_color=args.no_color))
    target = os.path.join(directory, "note_direction.docx")
    print("\n--- sillage scrub note_direction.docx ---")
    cmd_scrub(argparse.Namespace(input=target, output=None))
    return code


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sillage", description="Read your own files the way an adversary would.")
    p.add_argument("--version", action="version", version="sillage " + __version__)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="analyse files or folders")
    s.add_argument("paths", nargs="+")
    s.add_argument("-f", "--format", choices=("text", "json", "md"), default="text")
    s.add_argument("--min-severity", default="low", choices=("info", "low", "medium", "high"))
    s.add_argument("--fail-on", choices=("low", "medium", "high"), help="exit 1 if a finding reaches this severity (CI / pre-commit)")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true", help="repeat the explanation under every finding")
    s.set_defaults(fn=cmd_scan)

    c = sub.add_parser("scrub", help="write a cleaned copy (docx/xlsx/pptx/jpg)")
    c.add_argument("input")
    c.add_argument("-o", "--output")
    c.set_defaults(fn=cmd_scrub)

    d = sub.add_parser("demo", help="generate fictional files and analyse them")
    d.add_argument("--out", help="keep samples in this folder")
    d.add_argument("--no-color", action="store_true")
    d.set_defaults(fn=cmd_demo)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "fn", None):
        parser.print_help()
        return 2
    return args.fn(args)
