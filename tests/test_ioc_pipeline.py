"""Tests for extraction, defang/refang, classification, STIX and CSV."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ioc_pipeline.extract import extract_indicators, refang  # noqa: E402
from ioc_pipeline.stix import to_csv, to_stix_bundle, validate_stix_bundle  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def by_type(indicators, type_):
    return {i.value: i for i in indicators if i.type == type_}


class RefangTests(unittest.TestCase):
    def test_refang_forms(self):
        self.assertEqual(refang("hxxp://evil[.]com/x"), "http://evil.com/x")
        self.assertEqual(refang("user[@]example.com"), "user@example.com")
        self.assertEqual(refang("1.2.3[.]4"), "1.2.3.4")


class ExtractionTests(unittest.TestCase):
    def test_defanged_url_and_domain(self):
        indicators = extract_indicators("see hxxp://cdn[.]bad-example[.]xyz/a.bin now")
        self.assertIn("http://cdn.bad-example.xyz/a.bin", by_type(indicators, "url"))
        self.assertIn("cdn.bad-example.xyz", by_type(indicators, "domain"))

    def test_ip_validation_and_classification(self):
        indicators = extract_indicators(
            "bad 999.10.1.1 doc 203.0.113.66 priv 10.0.0.5 pub 8.8.8.8 loop 127.0.0.1")
        ips = by_type(indicators, "ipv4")
        self.assertNotIn("999.10.1.1", ips)
        self.assertEqual(ips["203.0.113.66"].classification, "documentation")
        self.assertEqual(ips["10.0.0.5"].classification, "private")
        self.assertEqual(ips["8.8.8.8"].classification, "public")
        self.assertEqual(ips["127.0.0.1"].classification, "reserved")

    def test_hash_lengths_not_double_counted(self):
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        indicators = extract_indicators(f"hash {sha256} end")
        self.assertEqual(len(by_type(indicators, "sha256")), 1)
        self.assertEqual(len(by_type(indicators, "sha1")), 0)
        self.assertEqual(len(by_type(indicators, "md5")), 0)

    def test_false_positives_rejected(self):
        indicators = extract_indicators("Wazuh 4.14.4 report-final.pdf notes.txt v1.2.3")
        self.assertEqual(by_type(indicators, "domain"), {})
        self.assertEqual(by_type(indicators, "ipv4"), {})

    def test_dedupe_and_occurrences(self):
        indicators = extract_indicators("203.0.113.9 then 203[.]0[.]113[.]9 again")
        ips = by_type(indicators, "ipv4")
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips["203.0.113.9"].occurrences, 2)

    def test_defanged_output(self):
        indicators = extract_indicators("mail bob@example.com ip 203.0.113.9")
        rendered = {i.defanged() for i in indicators}
        self.assertIn("bob[@]example[.]com", rendered)
        self.assertIn("203[.]0[.]113[.]9", rendered)


class SampleAndExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = "\n".join(
            (ROOT / "samples" / name).read_text(encoding="utf-8")
            for name in ("incident-notes.txt", "phishing-email.txt"))
        cls.indicators = extract_indicators(text)

    def test_samples_extract_expected_types(self):
        types = {i.type for i in self.indicators}
        self.assertEqual(types, {"ipv4", "domain", "url", "email",
                                 "md5", "sha1", "sha256"})

    def test_stix_bundle_valid_and_deterministic(self):
        bundle = to_stix_bundle(self.indicators)
        self.assertEqual(validate_stix_bundle(bundle), [])
        self.assertEqual(len(bundle["objects"]), len(self.indicators))
        self.assertEqual(bundle, to_stix_bundle(self.indicators))  # deterministic
        patterns = [o["pattern"] for o in bundle["objects"]]
        self.assertTrue(any("ipv4-addr" in p for p in patterns))
        self.assertTrue(any("SHA-256" in p for p in patterns))

    def test_csv_shape(self):
        rows = to_csv(self.indicators).strip().splitlines()
        self.assertEqual(rows[0], "type,value,defanged,classification,occurrences")
        self.assertEqual(len(rows), len(self.indicators) + 1)


if __name__ == "__main__":
    unittest.main()
