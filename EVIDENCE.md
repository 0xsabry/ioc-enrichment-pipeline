# Evidence — ioc-enrichment-pipeline

Literal command outputs from the revision re-run on 16 Dec 2026 (Python
3.12.3; pipeline standard-library only — the real `stix2` library is an
optional verification tool in `tools/validate_stix.py` only). Synthetic
sample data only; no live or production validation is claimed.
Screenshots/video in `docs/evidence/` were recorded 15 Dec 2026 and
predate this revision (`.example` sample domains, provenance columns,
`indicator_types: ["unknown"]`).

## Unit tests

Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`

```text
test_dedupe_and_occurrences (test_ioc_pipeline.ExtractionTests.test_dedupe_and_occurrences) ... ok
test_defanged_output (test_ioc_pipeline.ExtractionTests.test_defanged_output) ... ok
test_defanged_url_and_domain (test_ioc_pipeline.ExtractionTests.test_defanged_url_and_domain) ... ok
test_false_positives_rejected (test_ioc_pipeline.ExtractionTests.test_false_positives_rejected) ... ok
test_hash_lengths_not_double_counted (test_ioc_pipeline.ExtractionTests.test_hash_lengths_not_double_counted) ... ok
test_ip_validation_and_classification (test_ioc_pipeline.ExtractionTests.test_ip_validation_and_classification) ... ok
test_fixed_placeholder_timestamp_labelled (test_ioc_pipeline.ProvenanceAndTypeTests.test_fixed_placeholder_timestamp_labelled) ... ok
test_indicator_types_unknown_never_malicious_activity (test_ioc_pipeline.ProvenanceAndTypeTests.test_indicator_types_unknown_never_malicious_activity) ... ok
test_merge_across_files_keeps_both_sources (test_ioc_pipeline.ProvenanceAndTypeTests.test_merge_across_files_keeps_both_sources) ... ok
test_provenance_source_line_excerpt (test_ioc_pipeline.ProvenanceAndTypeTests.test_provenance_source_line_excerpt) ... ok
test_sample_domains_use_example_tld (test_ioc_pipeline.ProvenanceAndTypeTests.test_sample_domains_use_example_tld) ... ok
test_refang_forms (test_ioc_pipeline.RefangTests.test_refang_forms) ... ok
test_csv_shape (test_ioc_pipeline.SampleAndExportTests.test_csv_shape) ... ok
test_samples_extract_expected_types (test_ioc_pipeline.SampleAndExportTests.test_samples_extract_expected_types) ... ok
test_stix_bundle_valid_and_deterministic (test_ioc_pipeline.SampleAndExportTests.test_stix_bundle_valid_and_deterministic) ... ok

----------------------------------------------------------------------
Ran 15 tests in 0.009s

OK
```

## Demo run

Command: `PYTHONPATH=src python3 -m ioc_pipeline.cli samples/incident-notes.txt samples/phishing-email.txt --out /tmp/p3-out`

```text
indicators extracted: 13 {'domain': 2, 'email': 2, 'ipv4': 4, 'md5': 1, 'sha1': 1, 'sha256': 1, 'url': 2}
  domain  cdn-update[.]example-cdn[.]example [n/a] x1
  domain  login-verify[.]example-secure[.]example [n/a] x2
  email   billing[@]invoice-alerts[.]example-billing[.]example [n/a] x2
  email   soc-team[@]example[.]org [n/a] x1
  ipv4    10[.]20[.]30[.]40 [private] x1
  ipv4    192[.]168[.]1[.]1 [private] x1
  ipv4    198[.]51[.]100[.]23 [documentation] x1
  ipv4    203[.]0[.]113[.]66 [documentation] x2
  md5     d41d8cd98f00b204e9800998ecf8427e [n/a] x1
  sha1    da39a3ee5e6b4b0d3255bfef95601890afd80709 [n/a] x1
  sha256  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 [n/a] x1
  url     hxxp://cdn-update[.]example-cdn[.]example/payload[.]bin [n/a] x1
  url     hxxps://login-verify[.]example-secure[.]example/auth?ref=991 [n/a] x1
STIX bundle written: /tmp/p3-out/indicators.stix.json (13 objects, validation passed)
CSV written: /tmp/p3-out/indicators.csv
```

Demo numbers after the revision: 13 indicators (2 domain, 2 email,
4 ipv4, 1 md5, 1 sha1, 1 sha256, 2 url), 13 STIX objects. Sample domains
now use the reserved `.example` TLD. Every STIX indicator carries
`indicator_types: ["unknown"]` (unverified extraction, never
`malicious-activity`), provenance (source file, line, excerpt) in its
description and `x_provenance`, deterministic UUIDv5 IDs
(`uuid5(fixed namespace, "<type>:<value>")`), and a fixed placeholder
timestamp labelled as neither observation nor generation time.

## Generated CSV

Command: `cat /tmp/p3-out/indicators.csv`

```text
type,value,defanged,classification,occurrences,provenance
domain,cdn-update.example-cdn.example,cdn-update[.]example-cdn[.]example,n/a,1,samples/incident-notes.txt:3: The workstation contacted hxxp://cdn-update[.]example-cdn[.]example/payload.bin
domain,login-verify.example-secure.example,login-verify[.]example-secure[.]example,n/a,2,"samples/incident-notes.txt:6: A related domain, login-verify.example-secure.example, was seen in the proxy log.; samples/phishing-email.txt:7: hxxps://login-verify.example-secure.example/auth?ref=991 and confirm the"
email,billing@invoice-alerts.example-billing.example,billing[@]invoice-alerts[.]example-billing[.]example,n/a,2,samples/phishing-email.txt:3: From: billing[@]invoice-alerts[.]example-billing[.]example; samples/phishing-email.txt:10: Do not reply to billing@invoice-alerts.example-billing.example directly.
email,soc-team@example.org,soc-team[@]example[.]org,n/a,1,"samples/incident-notes.txt:13: Analyst contact for this case: soc-team@example.org (internal, benign)."
ipv4,10.20.30.40,10[.]20[.]30[.]40,private,1,samples/incident-notes.txt:10: Internal host 10.20.30.40 and gateway 192.168.1.1 appear in the same log and
ipv4,192.168.1.1,192[.]168[.]1[.]1,private,1,samples/incident-notes.txt:10: Internal host 10.20.30.40 and gateway 192.168.1.1 appear in the same log and
ipv4,198.51.100.23,198[.]51[.]100[.]23,documentation,1,samples/phishing-email.txt:8: attachment invoice.docm. A mirror is hosted at 198.51.100.23.
ipv4,203.0.113.66,203[.]0[.]113[.]66,documentation,2,"samples/incident-notes.txt:4: at 02:14 UTC. DNS resolved to 203.0.113.66, and a second stage was fetched; samples/incident-notes.txt:5: from 203[.]0[.]113[.]66 again ten minutes later (same host, defanged form)."
md5,d41d8cd98f00b204e9800998ecf8427e,d41d8cd98f00b204e9800998ecf8427e,n/a,1,samples/incident-notes.txt:9: with MD5 d41d8cd98f00b204e9800998ecf8427e recorded by the AV console.
sha1,da39a3ee5e6b4b0d3255bfef95601890afd80709,da39a3ee5e6b4b0d3255bfef95601890afd80709,n/a,1,samples/phishing-email.txt:9: The attachment SHA-1 was da39a3ee5e6b4b0d3255bfef95601890afd80709.
sha256,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,n/a,1,samples/incident-notes.txt:8: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
url,http://cdn-update.example-cdn.example/payload.bin,hxxp://cdn-update[.]example-cdn[.]example/payload[.]bin,n/a,1,samples/incident-notes.txt:3: The workstation contacted hxxp://cdn-update[.]example-cdn[.]example/payload.bin
url,https://login-verify.example-secure.example/auth?ref=991,hxxps://login-verify[.]example-secure[.]example/auth?ref=991,n/a,1,samples/phishing-email.txt:7: hxxps://login-verify.example-secure.example/auth?ref=991 and confirm the
```

## Real-tool verification (15 Dec 2026, historical)

The exported STIX bundle was parsed by the real `stix2` 3.0.2 library
(`pip install stix2`, validator in `tools/validate_stix.py`) and queried
with `jq` on 15 Dec 2026: Bundle with 13 objects. That run predates the
revision (sample domains, provenance and `indicator_types` have since
changed) and `stix2` was not re-run for the revision; the structural
validator in the pipeline and the unit tests above cover the revised
export. Numbers unchanged in count: 13 indicators, 13 STIX objects.
