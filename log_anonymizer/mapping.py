"""Persistent, human-editable mapping of real IPs/hostnames to their
anonymized replacements.

The mapping file is YAML so a user can open it in any editor, see exactly
what was anonymized to what, and hand-pick replacements before re-running
the tool. Re-running always reuses existing entries as-is (never reassigns
them), so previously-anonymized output stays byte-for-byte consistent with
new output. Only genuinely new IPs/hostnames seen in this run get freshly
allocated entries appended to the file.

File schema (version 1)::

    version: 1
    ips:
      203.0.113.5: 10.0.0.1
      203.0.113.9: 10.0.0.2
    hostnames:
      api.prod.example.com: server1
      db.prod.example.com: server2
    ignore:
      ips: []
      hostnames: [grafana.io]   # left untouched in output, e.g. known-public/
                                 # third-party hosts you don't want anonymized
    next_ip_index: 3
    next_hostname_index: 3

Users may freely:
  * edit any value on the right (e.g. change ``server1`` to ``web-node``,
    or ``10.0.0.1`` to ``10.0.0.99``) -- it sticks on every future run.
  * add entries to ``ignore`` to leave specific values untouched.
  * add brand-new ``ips``/``hostnames`` entries by hand before a run; the
    tool will not touch or reallocate them.

Users should not manually reuse a replacement value across two different
original keys -- the tool only guarantees *its own* allocations are unique;
hand-authored duplicates are the user's responsibility.
"""

from __future__ import annotations

import os
import socket
import struct
import tempfile
from dataclasses import dataclass, field

import yaml

CURRENT_VERSION = 1

# Private /8 reserved for anonymized IPs (RFC 1918). ~16.7M addresses.
_PRIVATE_BASE = struct.unpack("!I", socket.inet_aton("10.0.0.0"))[0]
_PRIVATE_MAX_INDEX = 0xFFFFFF - 1  # keep away from the .255.255.255 broadcast


def _index_to_private_ip(index: int) -> str:
    if index < 1 or index > _PRIVATE_MAX_INDEX:
        raise ValueError(
            f"Ran out of addresses in the 10.0.0.0/8 anonymization range "
            f"(index={index}). This dataset has more unique IPs than this "
            f"tool can anonymize into a single private /8."
        )
    return socket.inet_ntoa(struct.pack("!I", _PRIVATE_BASE + index))


def _empty_document() -> dict:
    return {
        "version": CURRENT_VERSION,
        "ips": {},
        "hostnames": {},
        "ignore": {"ips": [], "hostnames": []},
        "next_ip_index": 1,
        "next_hostname_index": 1,
    }


def load_document(path: str) -> dict:
    """Load the mapping YAML file, or return a fresh empty document if it
    does not exist yet."""
    if not os.path.exists(path):
        return _empty_document()

    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    doc = _empty_document()
    doc["version"] = data.get("version", CURRENT_VERSION)
    doc["ips"] = dict(data.get("ips") or {})
    doc["hostnames"] = dict(data.get("hostnames") or {})
    ignore = data.get("ignore") or {}
    doc["ignore"] = {
        "ips": list(ignore.get("ips") or []),
        "hostnames": list(ignore.get("hostnames") or []),
    }
    doc["next_ip_index"] = int(data.get("next_ip_index", 1))
    doc["next_hostname_index"] = int(data.get("next_hostname_index", 1))
    return doc


def save_document(path: str, doc: dict) -> None:
    """Atomically write the mapping document back to disk."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".mapping-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(doc, f, default_flow_style=False, sort_keys=False, allow_unicode=True)
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


@dataclass
class MappingStore:
    """In-memory view over a mapping document that allocates new entries on
    demand and tracks which original values are seen, so unseen entries can
    be reported and nothing is ever silently dropped."""

    doc: dict
    path: str
    _used_ips: set = field(default_factory=set, init=False)
    _used_hostnames: set = field(default_factory=set, init=False)
    seen_ips: set = field(default_factory=set, init=False)
    seen_hostnames: set = field(default_factory=set, init=False)

    @classmethod
    def load(cls, path: str) -> "MappingStore":
        doc = load_document(path)
        store = cls(doc=doc, path=path)
        store._used_ips = set(doc["ips"].values())
        store._used_hostnames = set(doc["hostnames"].values())
        return store

    def save(self) -> None:
        save_document(self.path, self.doc)

    # -- IPs ---------------------------------------------------------------

    def get_ip(self, original: str) -> str:
        self.seen_ips.add(original)
        if original in self.doc["ignore"]["ips"]:
            return original
        existing = self.doc["ips"].get(original)
        if existing is not None:
            return existing

        index = self.doc["next_ip_index"]
        candidate = _index_to_private_ip(index)
        while candidate in self._used_ips:
            index += 1
            candidate = _index_to_private_ip(index)

        self.doc["ips"][original] = candidate
        self._used_ips.add(candidate)
        self.doc["next_ip_index"] = index + 1
        return candidate

    # -- Hostnames -----------------------------------------------------------

    def get_hostname(self, original: str) -> str:
        self.seen_hostnames.add(original)
        if original in self.doc["ignore"]["hostnames"]:
            return original
        existing = self.doc["hostnames"].get(original)
        if existing is not None:
            return existing

        index = self.doc["next_hostname_index"]
        candidate = f"server{index}"
        while candidate in self._used_hostnames:
            index += 1
            candidate = f"server{index}"

        self.doc["hostnames"][original] = candidate
        self._used_hostnames.add(candidate)
        self.doc["next_hostname_index"] = index + 1
        return candidate
