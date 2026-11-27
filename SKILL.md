---
name: log-anonymizer
description: Anonymize IP addresses and FQDNs/hostnames in a folder of (possibly huge) log files, consistently and reversibly via an editable mapping file. Use this whenever logs containing real IPs/hostnames need to be shared, pasted, or analyzed without exposing real network identity.
---

# log-anonymizer

A CLI tool that streams log files (never loads a full file into memory),
finds IPv4 addresses and FQDN/hostnames, and replaces them with consistent
anonymized values tracked in a YAML mapping file. Ports (`:8080`) are always
preserved untouched.

## When to use this skill

Use it whenever asked to:
- "anonymize these logs", "scrub IPs/hostnames from these log files"
- prepare logs to paste into a ticket, chat, or share externally
- de-identify a large log directory before analysis, while keeping repeated
  values (same client IP, same server hostname) distinguishable from each
  other post-anonymization

Do not use it for structured data that isn't line-oriented text logs (e.g.
binary formats, pcap files) — it is a line-based regex text tool.

## How to invoke

From the project root (where `log_anonymizer/` lives):

```bash
python -m log_anonymizer --input-dir <LOGS_DIR> --output-dir <OUTPUT_DIR> --mapping <MAPPING_FILE>
```

Required:
- `--input-dir`: folder containing the logs (searched recursively, any file
  matching `--pattern`, default all files).
- `--output-dir`: where anonymized copies go, mirroring the input directory
  structure. Omit this and add `--scan-only` to only build/update the
  mapping file without writing output (useful to let a human review the
  mapping first).
- `--mapping`: path to the YAML mapping file. **Reuse the same path across
  runs on the same dataset** — this is what makes anonymization consistent
  and editable. If it doesn't exist yet, it's created.

Optional:
- `--pattern '*.log'` to restrict to certain filenames.
- `--extra-filename-ext yaml` (repeatable) if a dotted token like
  `service.proto` is being wrongly treated as a hostname — add its extension
  here instead of trying to fix it by hand in the output.

## Workflow for an agent

1. Run with `--scan-only` first if the dataset is large/unfamiliar, so the
   mapping file can be inspected before committing to output:
   ```bash
   python -m log_anonymizer --input-dir logs/ --mapping mapping.yaml --scan-only
   ```
2. Read `mapping.yaml`. It's a flat YAML file:
   ```yaml
   ips:
     203.0.113.5: 10.0.0.1
   hostnames:
     api.prod.example.com: server1
   ignore:
     ips: []
     hostnames: []
   ```
   If the user wants specific names (e.g. "call the main API host
   `gateway`, not `server1`"), edit the right-hand side of the relevant
   entry directly in this file. Do not change the left-hand side (the real
   value) — that's the lookup key. To leave a value untouched entirely, move
   it into `ignore.ips` / `ignore.hostnames` instead of `ips`/`hostnames`.
3. Re-run without `--scan-only` to produce output:
   ```bash
   python -m log_anonymizer --input-dir logs/ --output-dir anon_logs/ --mapping mapping.yaml
   ```
4. Re-running is always safe and idempotent for already-assigned values:
   existing mapping entries are never reassigned, so repeated runs (e.g.
   after adding more log files, or after further mapping edits) keep prior
   output values stable.

## Known, deliberate limitations

- IPv4 only (no IPv6) in this version.
- Hostnames need at least two dot-separated labels (`a.b`); single bare
  words like `localhost` are not detected (too prone to false positives as
  a general regex).
- Hostname detection is heuristic: a built-in list excludes common file
  extensions (`.log`, `.py`, `.yaml`, `.csv`, ...) from being mistaken for a
  TLD, but it is not a DNS validator. Fix any observed false
  positive/negative via `--extra-filename-ext` or the mapping file's
  `ignore` list — do not try to hand-tune the regex in `extractor.py` for a
  one-off corpus.

See `README.md` in this repo for full details, the mapping file schema, and
how to run the test suite (`python -m pytest -q`).
