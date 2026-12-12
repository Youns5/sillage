"""From raw findings to conclusions: what a patient stranger could deduce.

This is the point of the tool. A single field is trivia; a login convention,
a timezone and a file-server name together are a reconnaissance report.
"""

from __future__ import annotations

import os
import re
import unicodedata
from datetime import datetime
from typing import Callable, Dict, List, Sequence, Set, Tuple

from .model import KINDS, Finding, Report

PERSON_KINDS = {"author", "last_modified_by", "tracked_author", "comment_author", "camera_owner", "manager"}

_CONVENTIONS: List[Tuple[str, Callable[[str, str], str]]] = [
    ("first initial + last name", lambda f, l: f[0] + l),
    ("first.last", lambda f, l: f + "." + l),
    ("firstlast", lambda f, l: f + l),
    ("last + first initial", lambda f, l: l + f[0]),
    ("first_last", lambda f, l: f + "_" + l),
    ("last.first", lambda f, l: l + "." + f),
    ("f.last", lambda f, l: f[0] + "." + l),
]


def _norm(text: str) -> str:
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9 ]", "", text.lower()).strip()


def _first_last(name: str) -> Tuple[str, str]:
    if "," in name:
        last, _, first = name.partition(",")
        parts = (_norm(first) + " " + _norm(last)).split()
    else:
        parts = _norm(name).split()
    return (parts[0], parts[-1]) if len(parts) >= 2 else ("", "")


def person_key(value: str) -> str:
    return _norm(value)


def _find_convention(findings: Sequence[Finding]) -> List[str]:
    logins: Dict[str, str] = {}
    for f in findings:
        if f.kind == "username":
            logins[f.value.lower()] = "account name"
        elif f.kind == "email":
            logins[f.value.split("@")[0].lower()] = "e-mail local part"
    lines, used = [], set()
    for f in findings:
        if f.kind not in PERSON_KINDS:
            continue
        first, last = _first_last(f.value)
        if not first:
            continue
        for label, fn in _CONVENTIONS:
            cand = fn(first, last)
            if cand in logins and label not in used:
                used.add(label)
                lines.append(
                    "Naming convention exposed: %r (%s of %s) follows \"%s\". Anyone whose name is public "
                    "(conference badge, professional profile) can have their login derived." % (cand, logins[cand], f.value, label))
    return lines


def _parse_ts(s: str):
    for fmt in ("%Y-%m-%d %H:%M:%S",):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def infer(findings: Sequence[Finding]) -> List[str]:
    out: List[str] = []
    people: Dict[str, List[str]] = {}
    for f in findings:
        if f.kind in PERSON_KINDS:
            people.setdefault(f.value, []).append(KINDS[f.kind][0].lower())
    if len(people) >= 2:
        out.append("%d people left traces in this file (%s): the collaboration chain is readable."
                   % (len(people), "; ".join("%s as %s" % (n, "/".join(sorted(set(r)))) for n, r in people.items())))

    out.extend(_find_convention(findings))

    for f in findings:
        if f.kind == "timezone":
            out.append("The author's clock was set to %s: a region-sized hint that, across several files, can separate one office from another." % f.value)
        elif f.kind == "gps":
            out.append("Precise location recovered (%s). Six decimals is roughly 10 cm of resolution." % f.value)

    infra = [f.value for f in findings if f.kind in ("unc_path", "internal_host", "private_ip")]
    if infra:
        out.append("Internal names and addresses (%s) sketch the inside network without a single packet being sent."
                   % ", ".join(sorted(set(infra))[:4]))

    softs = sorted({f.value for f in findings if f.kind == "software"})
    if softs:
        out.append("Toolchain fingerprint: %s. Useful to choose a lure format and to look up version-specific weaknesses." % "; ".join(softs))

    if any(f.kind == "revision_history" for f in findings) or any(f.kind == "tracked_author" for f in findings):
        out.append("The file carries its own history: earlier or deleted content may be recoverable by anyone who opens it with the right tool.")

    created = next((_parse_ts(f.value) for f in findings if f.kind == "created"), None)
    modified = next((_parse_ts(f.value) for f in findings if f.kind == "modified"), None)
    if created and modified and modified > created:
        days = (modified - created).days
        out.append("Lifespan: created %s, last saved %s (%s). Drafting time and review rhythm are visible." % (
            created.strftime("%Y-%m-%d"), modified.strftime("%Y-%m-%d"), "same day" if days == 0 else "%d days later" % days))
    return out


_LINKABLE = {"username", "serial"} | PERSON_KINDS


def correlate(reports: Sequence[Report]) -> List[str]:
    """Pivot across files: one shared identifier links otherwise unrelated documents."""
    groups: Dict[Tuple[str, str], Tuple[str, Set[str]]] = {}
    shown: Dict[Tuple[str, str], str] = {}
    for r in reports:
        for f in r.findings:
            if f.kind not in _LINKABLE:
                continue
            key = ("person", person_key(f.value)) if f.kind in PERSON_KINDS else (f.kind, f.value.lower())
            label = "person" if f.kind in PERSON_KINDS else KINDS[f.kind][0].lower()
            shown.setdefault(key, f.value)
            groups.setdefault(key, (label, set()))[1].add(os.path.basename(r.path))
    lines = []
    for key, (label, files) in sorted(groups.items(), key=lambda kv: -len(kv[1][1])):
        if len(files) >= 2:
            lines.append(("\u201c%s\u201d (%s)" % (shown[key], label), sorted(files)))
    return ["%s appears in %d files (%s): one pivot links them." % (lab, len(fs), ", ".join(fs)) for lab, fs in lines]
