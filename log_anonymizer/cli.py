"""Command-line interface for log_anonymizer."""

from __future__ import annotations

import argparse
import os
import sys

from .anonymizer import anonymize_file, iter_log_files
from .mapping import MappingStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-anonymizer",
        description=(
            "Stream log files from a folder, find IP addresses and "
            "FQDNs/hostnames, and consistently replace them using a "
            "human-editable mapping file."
        ),
    )
    parser.add_argument(
        "--input-dir", "-i", required=True,
        help="Folder containing log files to scan (searched recursively).",
    )
    parser.add_argument(
        "--output-dir", "-o",
        help=(
            "Folder to write anonymized copies into (directory structure is "
            "mirrored from --input-dir). Required unless --scan-only is set."
        ),
    )
    parser.add_argument(
        "--mapping", "-m", default="mapping.yaml",
        help="Path to the mapping YAML file (default: ./mapping.yaml). "
             "Created on first run; reused and extended on later runs.",
    )
    parser.add_argument(
        "--pattern", "-p", default="*",
        help="Glob pattern for filenames to include (default: '*', i.e. all files).",
    )
    parser.add_argument(
        "--scan-only", action="store_true",
        help=(
            "Only scan input files and update the mapping file; do not write "
            "anonymized output. Use this to review/edit the mapping before "
            "generating output."
        ),
    )
    parser.add_argument(
        "--extra-filename-ext", action="append", default=[],
        metavar="EXT",
        help=(
            "Additional file extension (without dot) to treat as NOT a "
            "hostname when it's the final label of a dotted token (e.g. "
            "'-extra-filename-ext proto' to stop 'service.proto' from being "
            "anonymized as a hostname). Repeatable."
        ),
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.scan_only and not args.output_dir:
        parser.error("--output-dir is required unless --scan-only is set")

    if not os.path.isdir(args.input_dir):
        parser.error(f"--input-dir not found or not a directory: {args.input_dir}")

    extra_exts = frozenset(e.lower().lstrip(".") for e in args.extra_filename_ext)

    store = MappingStore.load(args.mapping)
    mapping_existed = os.path.exists(args.mapping)

    files = list(iter_log_files(args.input_dir, args.pattern))
    if not files:
        print(f"No files matched pattern {args.pattern!r} under {args.input_dir}", file=sys.stderr)

    for input_path in files:
        if args.scan_only:
            output_path = None
        else:
            rel = os.path.relpath(input_path, args.input_dir)
            output_path = os.path.join(args.output_dir, rel)

        print(f"Processing {input_path} ...")
        anonymize_file(input_path, output_path, store, extra_filename_extensions=extra_exts)

    store.save()

    verb = "Scanned" if args.scan_only else "Anonymized"
    print(
        f"{verb} {len(files)} file(s). "
        f"Mapping {'updated' if mapping_existed else 'created'} at {args.mapping} "
        f"({len(store.doc['ips'])} IPs, {len(store.doc['hostnames'])} hostnames)."
    )
    if args.scan_only:
        print("Review/edit the mapping file, then re-run without --scan-only to write anonymized output.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
