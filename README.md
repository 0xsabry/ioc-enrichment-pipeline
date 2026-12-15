# IOC Enrichment Pipeline (Offline)

Extracts indicators of compromise from unstructured text (incident notes,
phishing emails, reports), normalizes and deduplicates them, classifies
them, and exports a STIX 2.1 bundle plus CSV — fully offline, no DNS or
reputation lookups, Python 3 standard library only.

**Author:** Mohamed Sabry Hamdan — SOC Analyst L1 candidate, Egypt.

## Evidence

Screenshots and video recorded from a real terminal running the real
tools, 15 Dec 2026. Full literal outputs and install commands:
[EVIDENCE.md](EVIDENCE.md). Video: [demo.mp4](docs/evidence/demo.mp4).

The pipeline CLI on the two sample files (13 indicators extracted):

![Pipeline CLI](docs/evidence/toolkit-real.png)

The exported STIX bundle parsed by the real `stix2` 3.0.2 library
(`tools/validate_stix.py`) — Bundle with 13 objects:

![Real stix2 validation](docs/evidence/stix2-real.png)

Querying the bundle with `jq` and the CSV export:

![jq query and CSV](docs/evidence/jq-real.png)

![Recorded terminal demo](docs/evidence/demo.gif)

Unit tests (10 passing):

![Unit tests](docs/evidence/tests-real.png)

## Problem

Indicators arrive buried in prose, half of them defanged
(`hxxp://evil[.]com`, `user[@]example.com`), duplicated in different forms,
and mixed with false positives like version strings (`4.14.4`) and file
names (`report.pdf`). Analysts clean this up by hand before anything can be
shared or loaded into a TIP. This pipeline does that cleanup
deterministically: same input, byte-identical output.

## What it does

- **Refangs** defanged indicators before extraction (`hxxp`, `[.]`, `[@]`,
  `[dot]`), and can **defang** output for safe sharing.
- **Extracts** IPv4 addresses (octet-validated), domains, URLs, emails,
  MD5/SHA-1/SHA-256 hashes (longest-first, so a SHA-256 is never also
  counted as fragments).
- **Rejects false positives**: invalid IPs (`999.10.1.1`), version strings,
  dotted file names.
- **Deduplicates** across defanged/fanged forms and counts occurrences.
- **Classifies** IPs: public / private / reserved / RFC 5737 documentation.
- **Exports STIX 2.1**: one `indicator` object per IOC with STIX patterns
  (`[ipv4-addr:value = '…']`, `[file:hashes.'SHA-256' = '…']`, …),
  deterministic UUIDv5 IDs, and structural validation before writing.
- **Exports CSV** with type, value, defanged form, classification, count.

## Architecture

```
text files ──► extract.py ──► stix.py ──► indicators.stix.json
               refang, regex,   STIX 2.1     indicators.csv
               validate, dedupe bundle + CSV
```

## How to run

```bash
PYTHONPATH=src python3 -m ioc_pipeline.cli samples/incident-notes.txt samples/phishing-email.txt --out out/
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Sample output (actual run, see EVIDENCE.md)

The two synthetic sample files yield **13 indicators**
(4 IPv4, 2 domains, 2 URLs, 2 emails, 1 MD5, 1 SHA-1, 1 SHA-256), e.g.:

```text
indicators extracted: 13 {'domain': 2, 'email': 2, 'ipv4': 4, 'md5': 1, 'sha1': 1, 'sha256': 1, 'url': 2}
  ipv4    203[.]0[.]113[.]66 [documentation] x2
  ipv4    10[.]20[.]30[.]40 [private] x1
  url     hxxps://login-verify[.]example-secure[.]top/auth?ref=991 [n/a] x1
STIX bundle written: out/indicators.stix.json (13 objects, validation passed)
```

10 unit tests pass, including STIX structure validation and
deterministic-output checks.

## Honest limits

- Extraction is regex-based: it will miss obfuscations beyond the handled
  defang forms and cannot judge whether an indicator is actually malicious
  — classification is structural (private/public/etc.), not reputational.
- The exporter's own STIX validation is structural (required fields,
  pattern shape, unique IDs); the bundle was additionally parsed by the
  real `stix2` 3.0.2 library (13 objects — see Evidence). Timestamps are fixed
  placeholders, clearly labelled, not observation times.
- Domain TLD list is a curated subset; exotic TLDs may be missed.
- Sample data is synthetic (documentation IPs, invented domains, empty-file
  hashes). No live feed or production data was used.

## License

MIT — see [LICENSE](LICENSE).
## STIX output example

Running the CLI on the bundled samples writes `out/indicators.stix.json`: a
STIX 2.1 bundle with one deterministic-ID `indicator` object per extracted
indicator (13 objects for the two sample files). One object looks like this
(id and timestamp abbreviated):

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--<deterministic-uuid>",
  "pattern": "[ipv4-addr:value = '203.0.113.66']",
  "pattern_type": "stix",
  "valid_from": "<fixed placeholder timestamp>"
}
```

Notes for consumers:

- IDs are deterministic UUIDs and timestamps are fixed placeholders, so
  re-running on the same input produces a byte-identical bundle — safe to
  diff in version control.
- The address above is from the TEST-NET-3 documentation range; sample
  indicators are synthetic and are not live infrastructure.
- Validate a bundle before sharing it:
  `python3 tools/validate_stix.py out/indicators.stix.json`
  (the validator uses the real `stix2` library and prints the object count).
- Need a spreadsheet instead? The same run writes `out/indicators.csv` with
  one row per indicator.
