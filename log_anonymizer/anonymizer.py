"""Streaming, line-by-line anonymization of log files.

Nothing in this module ever reads an entire file into memory: files are
iterated line by line (Python file objects are lazy iterators over lines),
each line is transformed independently, and the result is written
immediately to the output stream before the next line is read. Memory use is
bounded by the longest single line, not by file size.
"""

from __future__ import annotations

import os
from typing import Iterable

from .extractor import find_matches
from .mapping import MappingStore

# Flush periodically so a long-running job doesn't lose the mapping file's
# newly-allocated entries if interrupted mid-run.
_SAVE_EVERY_N_LINES = 50_000


def anonymize_line(line: str, store: MappingStore, extra_filename_extensions: frozenset = frozenset()) -> str:
    """Return ``line`` with every detected IP/hostname replaced by its
    anonymized counterpart. Ports, surrounding punctuation, and everything
    else on the line are left untouched."""
    matches = find_matches(line, extra_filename_extensions=extra_filename_extensions)
    if not matches:
        return line

    out = []
    cursor = 0
    for start, end, kind, value in matches:
        out.append(line[cursor:start])
        if kind == "ip":
            out.append(store.get_ip(value))
        else:
            out.append(store.get_hostname(value))
        cursor = end
    out.append(line[cursor:])
    return "".join(out)


def iter_log_files(input_dir: str, pattern: str = "*") -> Iterable[str]:
    """Yield absolute paths of files under ``input_dir`` matching ``pattern``,
    recursively, in a stable sorted order."""
    import fnmatch

    matches = []
    for root, _dirs, files in os.walk(input_dir):
        for name in files:
            if fnmatch.fnmatch(name, pattern):
                matches.append(os.path.join(root, name))
    matches.sort()
    return matches


def anonymize_file(
    input_path: str,
    output_path: str | None,
    store: MappingStore,
    extra_filename_extensions: frozenset = frozenset(),
) -> None:
    """Stream ``input_path`` line by line, anonymizing as it goes.

    If ``output_path`` is given, anonymized lines are written there
    (directories created as needed). If ``output_path`` is None, the file is
    only scanned to populate/update the mapping store (dry-run / scan-only
    mode) and no output is written.
    """
    out_f = None
    if output_path is not None:
        out_dir = os.path.dirname(output_path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        out_f = open(output_path, "w", encoding="utf-8", newline="")

    lines_since_save = 0
    try:
        with open(input_path, "r", encoding="utf-8", errors="replace") as in_f:
            for line in in_f:
                anonymized = anonymize_line(line, store, extra_filename_extensions)
                if out_f is not None:
                    out_f.write(anonymized)

                lines_since_save += 1
                if lines_since_save >= _SAVE_EVERY_N_LINES:
                    store.save()
                    lines_since_save = 0
    finally:
        if out_f is not None:
            out_f.close()
