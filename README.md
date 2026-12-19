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

Unit tests (15 passing; screenshot predates the 16 Dec 2026 revision):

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
- **Extracts** IPv4 addresses (octet-validated), canonical IPv6 addresses
  (including bracketed URL hosts), domains, URLs, emails, MD5/SHA-1/SHA-256
  hashes (longest-first, so a SHA-256 is never also
  counted as fragments).
- **Normalizes internationalized URL and bare domains** to lower-case IDNA
  ASCII (A-label) form, so Unicode and punycode host spellings deduplicate.
- **Normalizes internationalized domains** to lower-case IDNA ASCII (A-label)
  form so Unicode and punycode host spellings deduplicate consistently.
- **Rejects false positives**: invalid IPs (`999.10.1.1`), version strings,
  dotted file names.
- **Deduplicates** across defanged/fanged forms and counts occurrences.
- **Classifies** IPs: public / private / reserved / documentation ranges.
- **Records provenance** for every occurrence: source file, 1-based line
  number and the original line as excerpt, carried into the CSV
  `provenance` column and each STIX indicator's description +
  `x_provenance` custom property.
- **Exports STIX 2.1**: one `indicator` object per IOC with STIX patterns
  (`[ipv4-addr:value = '…']`, `[ipv6-addr:value = '…']`,
  `[file:hashes.'SHA-256' = '…']`, …),
  deterministic UUIDv5 IDs, and structural validation before writing.
  Extraction is unverified (no reputation check), so every indicator is
  exported as `indicator_types: ["unknown"]` — never
  `"malicious-activity"`.
- **Exports CSV** with type, value, defanged form, classification, count
  and provenance.

### Deterministic IDs and timestamps

Indicator IDs are UUIDv5: `indicator--uuid5(NAMESPACE, "<type>:<value>")`
with a fixed project namespace constant in `src/ioc_pipeline/stix.py`;
the bundle ID is `bundle--uuid5(NAMESPACE, "bundle:" + sorted indicator
IDs)`. Identity depends only on type+value — provenance and occurrence
counts do not change an ID. `created`/`modified`/`valid_from` use a
fixed placeholder timestamp (`2026-01-01T00:00:00.000Z`) for
deterministic, diffable output; it is **not** an observation time and
**not** the generation time, and is labelled as such in every indicator
description and the `x_timestamp_note` custom property.

## Architecture

```
text files ──► extract.py ──► stix.py ──► indicators.stix.json
               refang, regex,   STIX 2.1     indicators.csv
               validate, dedupe bundle + CSV
```

## How to run

### Install from a checkout

Python 3.10 or newer is required. The application has no runtime dependencies
and does not make network requests. Install it in an isolated environment:

```bash
python3 -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install .
ioc-pipeline samples/incident-notes.txt samples/phishing-email.txt --out out/
```

The command writes `indicators.stix.json` and `indicators.csv` into `out/`.
Input files are read locally. CSV provenance excerpts preserve source lines,
so review output before sharing it if your source reports contain sensitive
material.

### Optional GitHub advisory lookup

For a CVE already extracted from a report, query GitHub's public [Global
Security Advisories endpoint](https://docs.github.com/en/rest/security-advisories/global-advisories):

```bash
ioc-github-advisories CVE-2021-44228
```

This optional command makes an HTTPS request to GitHub and prints matching
GHSA IDs, severity, package/version ranges, and advisory links as JSON. It uses
the public API without a token or additional runtime dependency. The default
IOC pipeline remains offline; advisory results are reference data and do not
verify that a scanned system is affected or that an IOC is malicious.

Example from a live API lookup (CVE-2021-44228, checked 2026-12-18):

```json
{
  "query": "CVE-2021-44228",
  "advisories": [
    {
      "ghsa_id": "GHSA-jfh8-c2jp-5v3q",
      "severity": "critical",
      "summary": "Remote code injection in Log4j",
      "html_url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"
    }
  ]
}
```

The integration is MIT-licensed with the rest of this repository. Support:
[mohamedsabry01144@gmail.com](mailto:mohamedsabry01144@gmail.com).
GitHub Developer Program registration has not been submitted; the owner must
review the integration and submit any application himself.

For development without installing the package:

```bash
PYTHONPATH=src python3 -m ioc_pipeline.cli samples/incident-notes.txt samples/phishing-email.txt --out out/
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Run the same suite after installation with `python -m unittest discover -s
tests -v` from the repository root.

## Sample output (actual run, see EVIDENCE.md)

The two synthetic sample files yield **13 indicators**
(4 IPv4, 2 domains, 2 URLs, 2 emails, 1 MD5, 1 SHA-1, 1 SHA-256), e.g.:

```text
indicators extracted: 13 {'domain': 2, 'email': 2, 'ipv4': 4, 'md5': 1, 'sha1': 1, 'sha256': 1, 'url': 2}
  ipv4    203[.]0[.]113[.]66 [documentation] x2
  ipv4    10[.]20[.]30[.]40 [private] x1
  url     hxxps://login-verify[.]example-secure[.]example/auth?ref=991 [n/a] x1
STIX bundle written: out/indicators.stix.json (13 objects, validation passed)
```

27 unit tests pass, including IDNA normalization and STIX structure validation,
deterministic-output checks, a regression test that no indicator is
exported as `malicious-activity`, and provenance checks. Sample domains
use the reserved `.example` TLD.

## Honest limits

- Extraction is regex-based: it will miss obfuscations beyond the handled
  defang forms and cannot judge whether an indicator is actually malicious
  — classification is structural (private/public/etc.), not reputational.
- The exporter's own STIX validation is structural (required fields,
  pattern shape, unique IDs); the bundle was additionally parsed by the
  real `stix2` 3.0.2 library (13 objects — see Evidence; `stix2` is an
  optional verification tool in `tools/validate_stix.py` only — the
  pipeline itself is standard-library only). Timestamps are a fixed,
  clearly labelled placeholder, not observation or generation times.
- Indicators are unverified extractions (`indicator_types: ["unknown"]`):
  presence in a report does not confirm an indicator is malicious.
- Domain TLD list is a curated subset; exotic TLDs may be missed.
- Sample data is synthetic (documentation IPs, invented domains, empty-file
  hashes). No live feed or production data was used.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose changes. Please run the test suite before opening a pull request.
