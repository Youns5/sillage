"""Terminal, Markdown and JSON output."""

from __future__ import annotations

import json
import os
import textwrap
from typing import List, Sequence

from . import __version__
from .analyze import verdict
from .model import Report, Severity

W = 92


class Palette:
    def __init__(self, enabled: bool) -> None:
        self.on = enabled

    def _w(self, code: str, s: str) -> str:
        return "\x1b[%sm%s\x1b[0m" % (code, s) if self.on else s

    def bold(self, s): return self._w("1", s)
    def dim(self, s): return self._w("2", s)
    def accent(self, s): return self._w("1;38;5;80", s)

    def sev(self, sev: Severity, s: str) -> str:
        return self._w({Severity.HIGH: "1;31", Severity.MEDIUM: "33", Severity.LOW: "36", Severity.INFO: "2"}[sev], s)


def human(n: int) -> str:
    return "%d B" % n if n < 1024 else "%.0f KB" % (n / 1024) if n < 2**20 else "%.1f MB" % (n / 2**20)


def _clip(s: str, n: int = 64) -> str:
    return s if len(s) <= n else s[:n - 1] + "..."


def _gauge(score: int) -> str:
    filled = int(round(score / 10.0))
    return "▰" * filled + "▱" * (10 - filled)


def _gauge_sev(score: int) -> Severity:
    return Severity.HIGH if score >= 50 else Severity.MEDIUM if score >= 20 else Severity.LOW


def _wrap(text: str, indent: str, first: str = "") -> List[str]:
    return textwrap.wrap(text, W - len(indent), initial_indent=first, subsequent_indent=" " * len(first)) or [text]


def render_text(reports: Sequence[Report], corr: Sequence[str], pal: Palette, min_sev: Severity, verbose: bool = False) -> str:
    explained = set()
    out = [pal.accent("▌sillage ") + pal.dim(__version__ + "  ·  what your files say before you do"), ""]
    for r in reports:
        out.append("┌ " + pal.bold(os.path.basename(r.path)) + pal.dim("   %s · %s" % (r.fmt.upper(), human(r.size))))
        if r.error:
            out.append("│ " + pal.sev(Severity.HIGH, "could not analyse: ") + r.error)
            out += ["└", ""]
            continue
        out.append("│ exposure " + pal.sev(_gauge_sev(r.score), _gauge(r.score)) + " %d/100 · %s" % (r.score, verdict(r.score)))
        shown = [f for f in r.findings if f.severity >= min_sev]
        if not shown:
            out.append("│ " + pal.dim("no trace worth reporting"))
        for f in shown:
            out.append("│")
            out.append("│ " + pal.sev(f.severity, "%-6s" % f.severity.name) + " %-17s" % f.label + _clip(f.value))
            pad = "│        "
            out.append(pad + pal.dim(_clip(f.source, 80)))
            if verbose or f.kind not in explained:
                explained.add(f.kind)
                for line in _wrap(f.why, pad, "↳ "):
                    out.append(pad + pal.dim(line))
        if r.inferences:
            out += ["│", "│ " + pal.accent("what a patient stranger could conclude")]
            for text in r.inferences:
                for i, line in enumerate(_wrap(text, "│   ", "• ")):
                    out.append("│   " + line)
        out += ["└", ""]
    if corr:
        out.append(pal.accent("pivots across files"))
        for text in corr:
            for line in _wrap(text, "  ", "• "):
                out.append("  " + line)
        out.append("")
    total = sum(1 for r in reports if not r.error)
    high = sum(1 for r in reports for f in r.findings if f.severity == Severity.HIGH)
    out.append(pal.dim("%d file(s) analysed · %d high-severity finding(s)" % (total, high)))
    return "\n".join(out) + "\n"


def render_markdown(reports: Sequence[Report], corr: Sequence[str], min_sev: Severity) -> str:
    out = ["# Sillage report", ""]
    for r in reports:
        out.append("## `%s`" % os.path.basename(r.path))
        if r.error:
            out += ["> could not analyse: %s" % r.error, ""]
            continue
        out += ["Exposure **%d/100** (%s) - %s, %s" % (r.score, verdict(r.score), r.fmt.upper(), human(r.size)), ""]
        shown = [f for f in r.findings if f.severity >= min_sev]
        if shown:
            out += ["| Severity | Kind | Value | Where |", "|---|---|---|---|"]
            for f in shown:
                out.append("| %s | %s | `%s` | %s |" % (f.severity.name, f.label, f.value.replace("|", "\\|"), f.source.replace("|", "\\|")))
            out.append("")
        if r.inferences:
            out += ["**What a patient stranger could conclude**", ""] + ["- " + t for t in r.inferences] + [""]
    if corr:
        out += ["## Pivots across files", ""] + ["- " + t for t in corr] + [""]
    return "\n".join(out)


def render_json(reports: Sequence[Report], corr: Sequence[str], min_sev: Severity) -> str:
    def conv(r: Report) -> dict:
        return {
            "path": r.path, "format": r.fmt, "size": r.size, "score": r.score, "verdict": verdict(r.score),
            "error": r.error, "inferences": r.inferences,
            "findings": [{"kind": f.kind, "label": f.label, "severity": f.severity.name, "value": f.value,
                          "source": f.source, "why": f.why} for f in r.findings if f.severity >= min_sev],
        }
    return json.dumps({"tool": "sillage", "version": __version__, "reports": [conv(r) for r in reports],
                       "correlations": list(corr)}, indent=2, ensure_ascii=False) + "\n"
