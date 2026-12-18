import io
import json
import unittest
from urllib.error import HTTPError, URLError
from unittest.mock import patch

from ioc_pipeline.github_advisories import (
    AdvisoryLookupError,
    lookup_advisories,
    main,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


class GitHubAdvisoryTests(unittest.TestCase):
    def test_lookup_uses_cve_query_and_returns_selected_package_data(self):
        payload = [{
            "ghsa_id": "GHSA-test-1234-5678",
            "cve_id": "CVE-2021-44228",
            "summary": "Example advisory",
            "severity": "critical",
            "html_url": "https://github.com/advisories/GHSA-test-1234-5678",
            "withdrawn_at": None,
            "identifiers": [{"type": "CVE", "value": "CVE-2021-44228"}],
            "vulnerabilities": [{
                "package": {"ecosystem": "Maven", "name": "org.example:pkg"},
                "vulnerable_version_range": "< 2.0",
                "first_patched_version": "2.0",
            }],
            "description": "Long text is intentionally not returned",
        }]
        captured = {}

        def opener(request, timeout):
            captured["url"] = request.full_url
            captured["headers"] = request.headers
            captured["timeout"] = timeout
            return FakeResponse(payload)

        result = lookup_advisories("cve-2021-44228", opener=opener)
        self.assertIn("cve_id=CVE-2021-44228", captured["url"])
        self.assertEqual(captured["timeout"], 10)
        self.assertEqual(captured["headers"]["User-agent"], "ioc-enrichment-pipeline")
        self.assertEqual(result[0]["severity"], "critical")
        self.assertEqual(result[0]["packages"][0]["first_patched_version"], "2.0")
        self.assertNotIn("description", result[0])

    def test_invalid_cve_is_rejected_before_network_access(self):
        with self.assertRaises(AdvisoryLookupError):
            lookup_advisories("not-a-cve", opener=lambda *args, **kwargs: self.fail())

    def test_http_and_network_errors_are_sanitized(self):
        for error in (
            HTTPError("url", 403, "private detail", {}, None),
            URLError("private detail"),
        ):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(AdvisoryLookupError) as raised:
                    lookup_advisories("CVE-2021-44228", opener=lambda *a, **k: (_ for _ in ()).throw(error))
                self.assertNotIn("private detail", str(raised.exception))

    def test_non_list_api_response_is_rejected(self):
        with self.assertRaises(AdvisoryLookupError):
            lookup_advisories("CVE-2021-44228", opener=lambda *a, **k: FakeResponse({"items": []}))

    def test_cli_emits_json_for_empty_result(self):
        stdout = io.StringIO()
        with patch("ioc_pipeline.github_advisories.lookup_advisories", return_value=[]), \
                patch("sys.stdout", stdout):
            self.assertEqual(main(["CVE-2021-44228"]), 0)
        self.assertEqual(json.loads(stdout.getvalue()), {
            "query": "CVE-2021-44228", "advisories": [],
        })


if __name__ == "__main__":
    unittest.main()
