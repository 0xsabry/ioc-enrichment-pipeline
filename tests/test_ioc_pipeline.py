"""Tests for extraction, defang/refang, classification, STIX and CSV."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ioc_pipeline.extract import (  # noqa: E402
    Indicator,
    extract_indicators,
    merge_indicators,
    refang,
)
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
        indicators = extract_indicators("see hxxp://cdn[.]bad-example[.]example/a.bin now")
        self.assertIn("http://cdn.bad-example.example/a.bin", by_type(indicators, "url"))
        self.assertIn("cdn.bad-example.example", by_type(indicators, "domain"))

    def test_defanged_url_scheme_is_case_insensitive(self):
        indicators = extract_indicators(
            "HTTP://example.com HtTpS://secure.example"
        )
        urls = by_type(indicators, "url")
        self.assertEqual(urls["HTTP://example.com"].defanged(),
                         "hxxp://example[.]com")
        self.assertEqual(urls["HtTpS://secure.example"].defanged(),
                         "hxxps://secure[.]example")

    def test_ip_validation_and_classification(self):
        indicators = extract_indicators(
            "bad 999.10.1.1 doc 203.0.113.66 priv 10.0.0.5 pub 8.8.8.8 loop 127.0.0.1")
        ips = by_type(indicators, "ipv4")
        self.assertNotIn("999.10.1.1", ips)
        self.assertEqual(ips["203.0.113.66"].classification, "documentation")
        self.assertEqual(ips["10.0.0.5"].classification, "private")
        self.assertEqual(ips["8.8.8.8"].classification, "public")
        self.assertEqual(ips["127.0.0.1"].classification, "reserved")

    def test_ipv6_normalization_classification_and_deduplication(self):
        indicators = extract_indicators(
            "2001:0db8:0:0::1 and 2001:db8::1, ::1 fd00::1 "
            "2606:4700:4700::1111 invalid 12345::1"
        )
        ips = by_type(indicators, "ipv6")
        self.assertEqual(ips["2001:db8::1"].occurrences, 2)
        self.assertEqual(ips["2001:db8::1"].classification, "documentation")
        self.assertEqual(ips["::1"].classification, "reserved")
        self.assertEqual(ips["fd00::1"].classification, "private")
        self.assertEqual(ips["2606:4700:4700::1111"].classification, "public")
        self.assertNotIn("12345::1", ips)

    def test_ipv6_url_host_is_extracted(self):
        indicators = extract_indicators("https://[2001:db8::5]:8443/a?q=1")
        self.assertIn("https://[2001:db8::5]:8443/a?q=1", by_type(indicators, "url"))
        self.assertIn("2001:db8::5", by_type(indicators, "ipv6"))
        self.assertEqual(len(by_type(indicators, "ipv4")), 0)

    def test_idn_hosts_normalize_and_deduplicate_as_ascii(self):
        indicators = extract_indicators(
            "https://bücher.xn--p1ai/path "
            "https://xn--bcher-kva.xn--p1ai/other "
            "xn--bcher-kva.xn--p1ai"
        )
        domains = by_type(indicators, "domain")
        self.assertEqual(set(domains), {"xn--bcher-kva.xn--p1ai"})
        self.assertEqual(domains["xn--bcher-kva.xn--p1ai"].occurrences, 3)
        self.assertEqual(len(by_type(indicators, "url")), 2)

    def test_malformed_punycode_url_host_is_not_a_domain(self):
        indicators = extract_indicators("https://xn--.example/path")
        self.assertEqual(by_type(indicators, "domain"), {})

    def test_ipv4_mapped_ipv6_is_not_double_counted_as_ipv4(self):
        indicators = extract_indicators("::ffff:192.0.2.1")
        self.assertIn("::ffff:c000:201", by_type(indicators, "ipv6"))
        self.assertEqual(len(by_type(indicators, "ipv4")), 0)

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
        emails = by_type(extract_indicators("Contact o'hara@example.com"), "email")
        self.assertEqual(set(emails), {"o'hara@example.com"})


class SampleAndExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.indicators = merge_indicators([
            extract_indicators(
                (ROOT / "samples" / name).read_text(encoding="utf-8"),
                source=f"samples/{name}")
            for name in ("incident-notes.txt", "phishing-email.txt")])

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
        email = by_type(extract_indicators("Contact o'hara@example.com"), "email")
        email_bundle = to_stix_bundle([email["o'hara@example.com"]])
        self.assertEqual(
            email_bundle["objects"][0]["pattern"],
            "[email-addr:value = 'o\\'hara@example.com']",
        )
        self.assertEqual(validate_stix_bundle(email_bundle), [])
        indicator = Indicator("url", "https://example.com/a\\b'c", "n/a")
        pattern = to_stix_bundle([indicator])["objects"][0]["pattern"]
        self.assertEqual(
            pattern,
            "[url:value = 'https://example.com/a\\\\b\\'c']",
        )

    def test_stix_ipv6_pattern(self):
        indicator = by_type(extract_indicators("2001:db8::1"), "ipv6")["2001:db8::1"]
        bundle = to_stix_bundle([indicator])
        self.assertEqual(
            bundle["objects"][0]["pattern"],
            "[ipv6-addr:value = '2001:db8::1']",
        )
        self.assertEqual(validate_stix_bundle(bundle), [])

    def test_csv_shape(self):
        rows = to_csv(self.indicators).strip().splitlines()
        self.assertEqual(rows[0],
                         "type,value,defanged,classification,occurrences,provenance")
        self.assertEqual(len(rows), len(self.indicators) + 1)


class ProvenanceAndTypeTests(unittest.TestCase):
    def test_indicator_types_unknown_never_malicious_activity(self):
        indicators = extract_indicators(
            "host cdn.bad-example.example ip 203.0.113.9", source="notes.txt")
        bundle = to_stix_bundle(indicators)
        for obj in bundle["objects"]:
            self.assertEqual(obj["indicator_types"], ["unknown"])
        self.assertNotIn("malicious-activity", str(bundle))

    def test_provenance_source_line_excerpt(self):
        indicators = extract_indicators(
            "first line\nsee 203[.]0[.]113[.]9 here\n203.0.113.9 again",
            source="samples/incident-notes.txt")
        ip = by_type(indicators, "ipv4")["203.0.113.9"]
        self.assertEqual(ip.occurrences, 2)
        self.assertEqual(
            [(e.source, e.line) for e in ip.provenance],
            [("samples/incident-notes.txt", 2),
             ("samples/incident-notes.txt", 3)])
        self.assertIn("203[.]0[.]113[.]9", ip.provenance[0].excerpt)
        obj = to_stix_bundle([ip])["objects"][0]
        self.assertEqual(obj["x_provenance"][0]["source"],
                         "samples/incident-notes.txt")
        self.assertEqual(obj["x_provenance"][0]["line"], 2)
        self.assertIn("samples/incident-notes.txt:2:", obj["description"])
        self.assertIn("samples/incident-notes.txt:2:", to_csv([ip]))

    def test_merge_across_files_keeps_both_sources(self):
        merged = merge_indicators([
            extract_indicators("a.example-secure.example", source="one.txt"),
            extract_indicators("x a.example-secure.example", source="two.txt"),
        ])
        domain = by_type(merged, "domain")["a.example-secure.example"]
        self.assertEqual(domain.occurrences, 2)
        self.assertEqual({e.source for e in domain.provenance},
                         {"one.txt", "two.txt"})

    def test_fixed_placeholder_timestamp_labelled(self):
        obj = to_stix_bundle(extract_indicators("203.0.113.9"))["objects"][0]
        self.assertEqual(obj["created"], "2026-01-01T00:00:00.000Z")
        self.assertEqual(obj["valid_from"], obj["created"])
        self.assertIn("fixed placeholder", obj["x_timestamp_note"])
        self.assertIn("not an observation time", obj["description"])

    def test_sample_domains_use_example_tld(self):
        indicators = merge_indicators([
            extract_indicators(
                (ROOT / "samples" / name).read_text(encoding="utf-8"),
                source=name)
            for name in ("incident-notes.txt", "phishing-email.txt")])
        values = " ".join(i.value for i in indicators)
        for banned in (".xyz", ".top", ".club"):
            self.assertNotIn(banned, values)
        self.assertIn("login-verify.example-secure.example",
                      by_type(indicators, "domain"))


if __name__ == "__main__":
    unittest.main()
