# Evidence — ioc-enrichment-pipeline

Literal command outputs from the local verification run on 15 Dec 2026 (Python 3.12.3, stdlib only). Synthetic sample data only; no live or production validation is claimed.

## Unit tests

Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`

```text
test_dedupe_and_occurrences (test_ioc_pipeline.ExtractionTests.test_dedupe_and_occurrences) ... ok
test_defanged_output (test_ioc_pipeline.ExtractionTests.test_defanged_output) ... ok
test_defanged_url_and_domain (test_ioc_pipeline.ExtractionTests.test_defanged_url_and_domain) ... ok
test_false_positives_rejected (test_ioc_pipeline.ExtractionTests.test_false_positives_rejected) ... ok
test_hash_lengths_not_double_counted (test_ioc_pipeline.ExtractionTests.test_hash_lengths_not_double_counted) ... ok
test_ip_validation_and_classification (test_ioc_pipeline.ExtractionTests.test_ip_validation_and_classification) ... ok
test_refang_forms (test_ioc_pipeline.RefangTests.test_refang_forms) ... ok
test_csv_shape (test_ioc_pipeline.SampleAndExportTests.test_csv_shape) ... ok
test_samples_extract_expected_types (test_ioc_pipeline.SampleAndExportTests.test_samples_extract_expected_types) ... ok
test_stix_bundle_valid_and_deterministic (test_ioc_pipeline.SampleAndExportTests.test_stix_bundle_valid_and_deterministic) ... ok

----------------------------------------------------------------------
Ran 10 tests in 0.006s

OK
```

## Demo run

Command: `PYTHONPATH=src python3 -m ioc_pipeline.cli samples/incident-notes.txt samples/phishing-email.txt --out /tmp/p3-out`

```text
indicators extracted: 13 {'domain': 2, 'email': 2, 'ipv4': 4, 'md5': 1, 'sha1': 1, 'sha256': 1, 'url': 2}
  domain  cdn-update[.]example-cdn[.]xyz [n/a] x1
  domain  login-verify[.]example-secure[.]top [n/a] x2
  email   billing[@]invoice-alerts[.]example-billing[.]club [n/a] x2
  email   soc-team[@]example[.]org [n/a] x1
  ipv4    10[.]20[.]30[.]40 [private] x1
  ipv4    192[.]168[.]1[.]1 [private] x1
  ipv4    198[.]51[.]100[.]23 [documentation] x1
  ipv4    203[.]0[.]113[.]66 [documentation] x2
  md5     d41d8cd98f00b204e9800998ecf8427e [n/a] x1
  sha1    da39a3ee5e6b4b0d3255bfef95601890afd80709 [n/a] x1
  sha256  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 [n/a] x1
  url     hxxp://cdn-update[.]example-cdn[.]xyz/payload[.]bin [n/a] x1
  url     hxxps://login-verify[.]example-secure[.]top/auth?ref=991 [n/a] x1
STIX bundle written: /tmp/p3-out/indicators.stix.json (13 objects, validation passed)
CSV written: /tmp/p3-out/indicators.csv
```

## Generated CSV

Command: `cat /tmp/p3-out/indicators.csv`

```text
type,value,defanged,classification,occurrences
domain,cdn-update.example-cdn.xyz,cdn-update[.]example-cdn[.]xyz,n/a,1
domain,login-verify.example-secure.top,login-verify[.]example-secure[.]top,n/a,2
email,billing@invoice-alerts.example-billing.club,billing[@]invoice-alerts[.]example-billing[.]club,n/a,2
email,soc-team@example.org,soc-team[@]example[.]org,n/a,1
ipv4,10.20.30.40,10[.]20[.]30[.]40,private,1
ipv4,192.168.1.1,192[.]168[.]1[.]1,private,1
ipv4,198.51.100.23,198[.]51[.]100[.]23,documentation,1
ipv4,203.0.113.66,203[.]0[.]113[.]66,documentation,2
md5,d41d8cd98f00b204e9800998ecf8427e,d41d8cd98f00b204e9800998ecf8427e,n/a,1
sha1,da39a3ee5e6b4b0d3255bfef95601890afd80709,da39a3ee5e6b4b0d3255bfef95601890afd80709,n/a,1
sha256,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,n/a,1
url,http://cdn-update.example-cdn.xyz/payload.bin,hxxp://cdn-update[.]example-cdn[.]xyz/payload[.]bin,n/a,1
url,https://login-verify.example-secure.top/auth?ref=991,hxxps://login-verify[.]example-secure[.]top/auth?ref=991,n/a,1
```

## Real-tool verification (15 Dec 2026)

Screenshots/video in `docs/evidence/` are recordings of a real terminal
(xterm on Xvfb, scrot/ffmpeg x11grab), not rendered images. The exported
STIX bundle was parsed by the real `stix2` 3.0.2 library
(`pip install stix2`, validator in `tools/validate_stix.py`) and queried
with `jq`:

```bash
$ PYTHONPATH=src python3 -m ioc_pipeline.cli samples/incident-notes.txt samples/phishing-email.txt --out /tmp/ioc-out
indicators extracted: 13 {'domain': 2, 'email': 2, 'ipv4': 4, 'md5': 1, 'sha1': 1, 'sha256': 1, 'url': 2}
STIX bundle written: /tmp/ioc-out/indicators.stix.json (13 objects, validation passed)
CSV written: /tmp/ioc-out/indicators.csv
$ python3 tools/validate_stix.py /tmp/ioc-out/indicators.stix.json
stix2 3.0.2: parsed Bundle with 13 objects
indicator indicator--e8d9f2bb-19d0-551b-b52b-9e79cef49457 [domain-name:value = 'cdn-update.example-cdn.xyz']
... (13 indicator lines)
$ jq -r '.objects[] | [.type, .pattern] | @tsv' /tmp/ioc-out/indicators.stix.json | head -8
indicator	[domain-name:value = 'cdn-update.example-cdn.xyz']
...
```
Numbers unchanged: 13 indicators, 13 STIX objects, 10 unit tests pass.
