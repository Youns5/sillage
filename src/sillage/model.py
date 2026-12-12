"""Data model: what a finding is, and why each kind of finding matters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional, Tuple


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, text: str) -> "Severity":
        try:
            return cls[text.strip().upper()]
        except KeyError:
            raise ValueError("unknown severity: %r" % text)


H, M, L, I = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO

# kind -> (human label, default severity, what an adversary gains)
KINDS: Dict[str, Tuple[str, Severity, str]] = {
    "author": ("Author", M, "A real name bound to this file. Seeds social-engineering pretexts and lets an analyst pivot to professional profiles."),
    "last_modified_by": ("Last editor", M, "A second person in the chain: shows who reviews or approves this kind of document."),
    "tracked_author": ("Revision author", M, "Tracked changes keep who edited what, and sometimes the deleted text itself."),
    "comment_author": ("Comment author", M, "Reviewers and their internal remarks stay inside the file."),
    "username": ("System account", H, "Frequently identical to the directory login. A valid account name is half of a credential."),
    "company": ("Organisation", L, "Organisation name taken from the office-suite licence."),
    "manager": ("Manager", M, "Names a line manager: a ready-made impersonation target."),
    "software": ("Software", L, "Exact tooling and version. Lets an adversary pick payload formats and look up version-specific weaknesses."),
    "template": ("Template", L, "Template path or name; local paths expose account names and folder layout."),
    "created": ("Created", I, "Creation timestamp."),
    "modified": ("Modified", I, "Last-modification timestamp."),
    "doc_title": ("Title / tags", I, "Descriptive metadata."),
    "timezone": ("Clock offset", L, "The author's clock offset narrows their region and can tell two offices apart."),
    "gps": ("GPS position", H, "Exact coordinates of where the photo was taken - frequently a home or a restricted site."),
    "device": ("Device", L, "Camera, phone or lens model."),
    "serial": ("Serial / ID", M, "A stable identifier: it links every file from the same device, across accounts and platforms."),
    "camera_owner": ("Device owner", M, "The owner's name, set once in the device settings and then written into every photo."),
    "custom_property": ("Custom property", L, "Free-form properties added by plug-ins, DMS or users. Often internal project codes or classifications."),
    "external_target": ("External target", L, "A link or template the file points to; local and network targets expose internal layout."),
    "unc_path": ("Network share", H, "Internal file server and share name: maps the network without touching it."),
    "internal_host": ("Internal host", M, "Hostname under an internal-only suffix."),
    "private_ip": ("Private IP", M, "Fragment of the internal addressing plan."),
    "email": ("E-mail address", L, "Address and, by extension, the naming convention behind it."),
    "secret": ("Secret", H, "Credential or key material in clear text. Value is masked in every output."),
    "revision_history": ("Revision history", M, "Incremental saves: earlier versions of the content may still be recoverable from the file."),
}


@dataclass
class Finding:
    kind: str
    value: str
    severity: Severity
    source: str
    why: str

    @property
    def label(self) -> str:
        return KINDS[self.kind][0]


def make(kind: str, value: str, source: str, severity: Optional[Severity] = None) -> Finding:
    label, sev, why = KINDS[kind]
    return Finding(kind, value, severity if severity is not None else sev, source, why)


@dataclass
class Report:
    path: str
    fmt: str
    size: int
    findings: List[Finding] = field(default_factory=list)
    inferences: List[str] = field(default_factory=list)
    score: int = 0
    error: Optional[str] = None

    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)
