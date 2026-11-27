# log-anonymizer

Scan a folder of (potentially huge) log files, find every IP address and
FQDN/hostname, and replace them with consistent, anonymized placeholders —
without ever loading a full file into memory.

- **Streaming**: files are read and written line by line. Memory use is
  bounded by the longest single line, regardless of file size.
- **Consistent**: the same original IP/hostname always maps to the same
  anonymized value, both within one run and across repeated runs, as long as
  the mapping file is kept.
- **Editable**: the first run creates a human-readable mapping file. Open it,
  rename any value to whatever you want (e.g. `server1` → `payments-api`,
  `10.0.0.1` → `10.0.0.99`), and re-run — your edits are preserved forever;
  only genuinely new values get freshly allocated entries.
- **Port-safe**: `host:port` and `ip:port` are detected without consuming
  the port — only the host/IP part is replaced, the port is left as-is.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

(Or `pip install -e .` to also get the `log-anonymizer` console script.)

## Usage

```bash
python -m log_anonymizer --input-dir ./logs --output-dir ./anon_logs --mapping mapping.yaml
```

This will:
1. Load `mapping.yaml` (created fresh if it doesn't exist).
2. Recursively walk `./logs`, streaming every file line by line.
3. Replace every detected IP/hostname using the mapping, allocating new
   entries for anything not seen before.
4. Mirror `./logs`'s directory structure under `./anon_logs` with the
   anonymized content.
5. Save the (possibly updated) mapping back to `mapping.yaml`.

### Reviewing the mapping before writing output

For a first pass on an unfamiliar/huge dataset, scan without writing output,
review the mapping, hand-edit anything you want, then run for real:

```bash
python -m log_anonymizer --input-dir ./logs --mapping mapping.yaml --scan-only
# ... edit mapping.yaml ...
python -m log_anonymizer --input-dir ./logs --output-dir ./anon_logs --mapping mapping.yaml
```

### Re-running after editing the mapping

Just run the same command again. Every value already present in
`mapping.yaml` is reused exactly as written; nothing is reallocated. This
means:
* You can rename any anonymized value and regenerate output as many times as
  you like — previously assigned values never drift.
* You can add new log files/folders over time and only the new IPs/hostnames
  get new entries appended.

### CLI flags

| Flag | Description |
|---|---|
| `--input-dir`, `-i` | Folder to scan recursively (required). |
| `--output-dir`, `-o` | Folder to write anonymized output into, mirroring input structure (required unless `--scan-only`). |
| `--mapping`, `-m` | Path to the mapping YAML file (default: `./mapping.yaml`). |
| `--pattern`, `-p` | Glob for filenames to include (default: `*`, i.e. everything). |
| `--scan-only` | Update the mapping file but don't write output. |
| `--extra-filename-ext EXT` | Treat `*.EXT` as a filename, not a hostname, when excluding false positives (repeatable). |

## The mapping file

YAML, created at the path given by `--mapping`:

```yaml
version: 1
ips:
  203.0.113.5: 10.0.0.1
  203.0.113.9: 10.0.0.2
hostnames:
  api.prod.example.com: server1
  db.prod.example.com: server2
ignore:
  ips: []
  hostnames: []
next_ip_index: 3
next_hostname_index: 3
```

- **`ips`** / **`hostnames`**: original → anonymized value. Edit the
  right-hand side freely; the left-hand side (the real value) must not be
  changed, since that's the lookup key.
- **`ignore`**: list originals here to leave them untouched in the output
  (e.g. a known-public third-party host, or `127.0.0.1`).
- **`next_ip_index`** / **`next_hostname_index`**: internal counters used to
  allocate the *next* new value. You normally don't need to touch these —
  they only matter for picking the next auto-generated slug/address, and the
  tool will skip past any index that would collide with a value you set by
  hand.

Anonymized IPs are allocated sequentially inside `10.0.0.0/8` (a private,
non-routable range), so output never contains real-looking public IPs.
Anonymized hostnames are always `server<N>` per the required slug model —
the full original hostname (all labels) is replaced by a single slug, it is
not restructured into a fake FQDN.

Treat the mapping file as the key that unlocks which real IP/hostname is
behind each anonymized value — store and share it with the same care as the
original logs.

## What counts as an IP / hostname

- **IPv4** addresses (e.g. `10.0.0.1`), matched with octet-range validation
  (`0–255`) and word boundaries so they aren't picked out of version strings
  like `2024.11.27` or a longer digit run.
- **FQDN/hostnames**: dotted tokens with 2+ labels whose final label is
  alphabetic (e.g. `api.example.com`, `db.internal.corp`). A built-in list of
  common file extensions (`.log`, `.py`, `.yaml`, `.csv`, `.json`, `.conf`, …)
  is excluded so ordinary log lines that mention filenames aren't
  misidentified as hostnames; extend this via `--extra-filename-ext` or the
  `ignore` list.

**Not covered in v1** (documented limitation, not a silent gap):
- IPv6 addresses.
- Bare single-label hostnames (e.g. `localhost`, `myhost` with no dot) —
  these are too easily confused with ordinary words to detect reliably with
  a regex; add specific ones to the input via the `ignore`/mapping file by
  hand if you need them handled, or treat this as a known gap for your data.
- Perfect FQDN detection: regex-based DNS matching is inherently
  heuristic. Any false positive/negative you find should be fixed via the
  `ignore` list or `--extra-filename-ext`, not by trying to perfect the
  regex for every corpus.

## Development

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

Project layout:

```
log_anonymizer/
  extractor.py   # regex-based detection of IPs/hostnames in one line
  mapping.py     # the YAML mapping file: load/save/allocate, user-edit safe
  anonymizer.py  # streaming line-by-line file processing
  cli.py         # argparse entry point
tests/
  test_extractor.py
  test_mapping.py
  test_anonymizer.py
  test_cli.py
  fixtures/sample.log
```

Each module is independently testable and has a single responsibility:
`extractor` never touches files, `mapping` never touches regexes,
`anonymizer` wires the two together one line at a time, and `cli` is a thin
argument-parsing shell around `anonymizer`/`mapping`. Keep it that way when
extending the tool (e.g. adding IPv6 support only touches `extractor.py` and
the `MappingStore` IP-allocation logic).

See [`SKILL.md`](SKILL.md) for guidance aimed at other LLMs/agents invoking
this tool.
