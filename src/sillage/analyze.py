"""Orchestration: bytes in, Report out."""

from __future__ import annotations

import os
from typing import Dict, List, Tuple

from . import patterns
from .extractors import jpeg, ooxml, pdf
from .inference import infer
from .model import Finding, Report, Severity

MAX_FILE = 100 * 2**20

HANDLERS = {
    ".docx": ("docx", ooxml), ".docm": ("docx", ooxml), ".dotx": ("docx", ooxml),
    ".xlsx": ("xlsx", ooxml), ".xlsm": ("xlsx", ooxml),
    ".pptx": ("pptx", ooxml), ".pptm": ("pptx", ooxml),
    ".pdf": ("pdf", pdf),
    ".jpg": ("jpeg", jpeg), ".jpeg": ("jpeg", jpeg),
}

_WEIGHT = {Severity.HIGH: 30, Severity.MEDIUM: 12, Severity.LOW: 4, Severity.INFO: 0}
_NO_SCAN = {"created", "modified", "gps", "timezone"}


def supported(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in HANDLERS


def score(findings: List[Finding]) -> int:
    """Diminishing returns per kind: the first hit counts fully, the second half, the rest nothing."""
    seen: Dict[str, int] = {}
    total = 0.0
    for f in sorted(findings, key=lambda f: -f.severity):
        n = seen.get(f.kind, 0)
        seen[f.kind] = n + 1
        total += _WEIGHT[f.severity] * (1.0, 0.5)[n] if n < 2 else 0
    return min(100, int(round(total)))


def verdict(value: int) -> str:
    if value == 0:
        return "clean"
    if value < 20:
        return "faint trace"
    if value < 50:
        return "readable"
    if value < 80:
        return "loud"
    return "open book"


def _merge(findings: List[Finding]) -> List[Finding]:
    merged: Dict[Tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.kind, f.value)
        if key not in merged:
            merged[key] = f
        elif f.source not in merged[key].source and merged[key].source.count(";") < 2:
            merged[key].source += "; " + f.source
    return sorted(merged.values(), key=lambda f: (-f.severity, f.kind, f.value))


def analyze_bytes(name: str, data: bytes) -> Report:
    ext = os.path.splitext(name)[1].lower()
    if ext not in HANDLERS:
        return Report(name, "unknown", len(data), error="unsupported file type %r" % ext)
    fmt, module = HANDLERS[ext]
    report = Report(name, fmt, len(data))
    try:
        findings, blobs = module.extract(data)
    except (ValueError, OSError) as exc:
        report.error = str(exc)
        return report

    extra: List[Finding] = []
    for f in findings:
        if f.kind not in _NO_SCAN:
            extra.extend(patterns.scan_text(f.value, f.source))
    for source, text in blobs:
        extra.extend(patterns.scan_text(text, source))

    report.findings = _merge(findings + extra)
    report.inferences = infer(report.findings)
    report.score = score(report.findings)
    return report


def analyze_path(path: str) -> Report:
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE:
            return Report(path, "unknown", size, error="file larger than %d MB, skipped" % (MAX_FILE // 2**20))
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return Report(path, "unknown", 0, error=str(exc))
    report = analyze_bytes(path, data)
    return report
