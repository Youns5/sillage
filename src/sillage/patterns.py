"""Free-text pattern scanning: paths, shares, addresses, credentials.

Secrets are never kept: only a masked form leaves this module.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List

from .model import Finding, make

MAX_TEXT = 2 * 1024 * 1024
_GENERIC_ACCOUNTS = {"public", "default", "default user", "all users", "shared"}

_WIN = re.compile(r"(?<![A-Za-z])[A-Za-z]:\\+(?:Users|Documents and Settings)\\+([^\\/:*?\"<>|\r\n]{1,64}?)\\+", re.I)
_NIX = re.compile(r"(?<![\w.:/-])/home/([a-z_][a-z0-9_.-]{0,31})/")
_MAC = re.compile(r"(?<![\w.:/-])/Users/([^/\s\"'<>]{1,64})/")
_UNC = re.compile(r"(?<![\\\w:])\\\\+([A-Za-z0-9][A-Za-z0-9._-]{1,62})\\+([^\s\\\"'<>|]{1,80})")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST = re.compile(r"\b[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{1,63})*\.(?:corp|internal|intranet|lan|local|priv|home)\b", re.I)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}")
_URL_CRED = re.compile(r"(https?://)([^/\s:@\"<>]{1,64}):([^/\s@\"<>]{1,128})@([^\s\"<>]+)")
_QUERY_SECRET = re.compile(r"[?&;](?:api[_-]?key|access[_-]?token|token|secret|signature|sig|password|pwd)=([^&\s\"'<>]{6,})", re.I)
_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GH = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")
_PEM = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")


def mask(secret: str, keep: int = 4) -> str:
    """Keep a tiny prefix so the reader can locate it; never the secret."""
    return "%s... (%d chars)" % (secret[:keep], len(secret))


def scan_text(text: str, source: str) -> List[Finding]:
    text = text[:MAX_TEXT]
    out: List[Finding] = []

    for rx in (_WIN, _NIX, _MAC):
        for m in rx.finditer(text):
            user = m.group(1).strip()
            if user and user.lower() not in _GENERIC_ACCOUNTS:
                out.append(make("username", user, source))

    for m in _UNC.finditer(text):
        out.append(make("unc_path", "\\\\%s\\%s" % (m.group(1), m.group(2)), source))

    for m in _IPV4.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group())
        except ValueError:
            continue
        if ip.is_private and not (ip.is_loopback or ip.is_link_local or ip.is_unspecified):
            out.append(make("private_ip", str(ip), source))

    for m in _HOST.finditer(text):
        out.append(make("internal_host", m.group().lower(), source))

    # strip user:password@host URLs first, or the password would be read as an e-mail local part
    for m in _EMAIL.finditer(_URL_CRED.sub(" ", text)):
        out.append(make("email", m.group(), source))

    for m in _URL_CRED.finditer(text):
        out.append(make("secret", "%s%s:****@%s" % (m.group(1), m.group(2), m.group(4)[:60]), source))
    for m in _QUERY_SECRET.finditer(text):
        out.append(make("secret", "query parameter " + mask(m.group(1)), source))
    for m in _AWS.finditer(text):
        out.append(make("secret", "AWS access key id " + mask(m.group()), source))
    for m in _GH.finditer(text):
        out.append(make("secret", "GitHub token " + mask(m.group()), source))
    if _PEM.search(text):
        out.append(make("secret", "PEM private key block", source))

    return out
