"""Regex-based extraction of IPv4 addresses and FQDN/hostnames from a single
line of log text.

Design notes
------------
* Matching is done per-line (callers stream files one line at a time; this
  module never sees more than one line at once).
* Ports are never part of a match: the IPv4 pattern stops at the address
  itself, and the hostname pattern's character class excludes ``:``. Any
  trailing ``:8080`` in the source text is therefore left untouched by the
  substitution machinery in :mod:`log_anonymizer.anonymizer`.
* The hostname pattern is a best-effort heuristic (DNS has no fully reliable
  regex grammar). To cut down on false positives from log lines that mention
  filenames (``app.py``, ``error.log``, ``config.yaml`` ...), matches whose
  final label is a well-known non-TLD extension are rejected by
  :func:`is_probably_filename`. Anything that still slips through (or any
  real hostname that gets missed) can be handled via the mapping file's
  ``ignore`` list -- see README.md.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# IPv4
# ---------------------------------------------------------------------------

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

# Lookbehind/lookahead on word-or-dot chars prevents matching a sub-sequence
# of a longer dotted-decimal run (e.g. version strings) or a token embedded
# in a larger alphanumeric word, and prevents a 4-octet match from being
# extended/truncated incorrectly.
IPV4_RE = re.compile(
    rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?![\w.])"
)

# ---------------------------------------------------------------------------
# FQDN / hostname
# ---------------------------------------------------------------------------

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"

# At least two labels, final label alphabetic only (2-63 chars) so bare IPv4
# addresses (whose final label is numeric) never match here. The lookbehind/
# lookahead on word/dot/hyphen chars keeps the match from bleeding into a
# surrounding longer token.
HOSTNAME_RE = re.compile(
    rf"(?<![\w.-])(?:{_LABEL}\.)+[A-Za-z]{{2,63}}(?![\w.-])"
)

# Common non-DNS file extensions that would otherwise be mistaken for a TLD
# when they appear as the final "label" of a dotted token (e.g. "error.log",
# "app.py", "config.yaml"). Extend via the mapping file's ignore list for
# anything project-specific that isn't covered here.
DEFAULT_FILENAME_EXTENSIONS = frozenset(
    {
        "log", "txt", "py", "pyc", "java", "class", "jar", "js", "ts", "jsx",
        "tsx", "json", "yaml", "yml", "xml", "csv", "tsv", "conf", "cfg",
        "ini", "ko", "so", "dll", "exe", "sh", "bat", "ps1", "sql", "bak",
        "tmp", "gz", "tar", "zip", "rar", "7z", "tgz", "pdf", "doc", "docx",
        "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "svg",
        "ico", "html", "htm", "css", "scss", "md", "rst", "toml", "lock",
        "pem", "crt", "key", "p12", "jks", "war", "ear", "go", "rb", "php",
        "c", "h", "cpp", "hpp", "rs", "env",
    }
)


def is_probably_filename(hostname: str, extra_extensions: frozenset = frozenset()) -> bool:
    """Return True if ``hostname`` looks like ``name.ext`` for a filename
    extension rather than a real FQDN (e.g. ``error.log``, ``app.py``).

    Only single-dot tokens are considered: a filename almost never has two+
    dots, whereas a real FQDN commonly does (``api.prod.example.com``), so a
    token with 2+ dots is never rejected by this check.
    """
    if hostname.count(".") != 1:
        return False
    ext = hostname.rsplit(".", 1)[1].lower()
    return ext in DEFAULT_FILENAME_EXTENSIONS or ext in extra_extensions


def find_matches(line: str, extra_filename_extensions: frozenset = frozenset()):
    """Yield ``(start, end, kind, value)`` tuples for every IP/hostname match
    found in ``line``, in left-to-right order, with overlaps resolved so each
    character of the line is claimed by at most one match.

    ``kind`` is either ``"ip"`` or ``"hostname"``.
    """
    candidates = []

    for m in IPV4_RE.finditer(line):
        candidates.append((m.start(), m.end(), "ip", m.group(0)))

    for m in HOSTNAME_RE.finditer(line):
        value = m.group(0)
        if is_probably_filename(value, extra_filename_extensions):
            continue
        candidates.append((m.start(), m.end(), "hostname", value))

    # Resolve overlaps: sort by start, then prefer the longer match.
    candidates.sort(key=lambda c: (c[0], -(c[1] - c[0])))

    resolved = []
    last_end = -1
    for start, end, kind, value in candidates:
        if start < last_end:
            continue  # overlaps a previously accepted (longer/earlier) match
        resolved.append((start, end, kind, value))
        last_end = end

    return resolved
