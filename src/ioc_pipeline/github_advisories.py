"""Optional lookup of CVEs in GitHub's public global advisory database."""

from __future__ import annotations

import argparse
import json
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
API_URL = "https://api.github.com/advisories"


class AdvisoryLookupError(RuntimeError):
    """Raised for invalid input, transport failures, or invalid API responses."""


def lookup_advisories(cve_id: str, *, opener=urlopen) -> list[dict]:
    """Return selected advisory fields for one CVE, without requiring a token."""
    normalized = cve_id.upper()
    if not CVE_PATTERN.fullmatch(normalized):
        raise AdvisoryLookupError("CVE ID must match CVE-YYYY-NNNN or longer.")

    request = Request(
        f"{API_URL}?{urlencode({'cve_id': normalized})}",
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ioc-enrichment-pipeline",
        },
    )
    try:
        with opener(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        status = exc.code
        exc.close()
        raise AdvisoryLookupError(
            f"GitHub advisory lookup returned HTTP {status}."
        ) from None
    except (URLError, TimeoutError, OSError):
        raise AdvisoryLookupError("GitHub advisory lookup could not reach the API.") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AdvisoryLookupError("GitHub advisory API returned invalid JSON.") from None

    if not isinstance(payload, list):
        raise AdvisoryLookupError("GitHub advisory API returned an unexpected response.")

    results = []
    for advisory in payload:
        if not isinstance(advisory, dict):
            continue
        identifiers = advisory.get("identifiers", [])
        if not isinstance(identifiers, list):
            identifiers = []
        cves = [
            item.get("value") for item in identifiers
            if isinstance(item, dict) and item.get("type") == "CVE"
        ]
        vulnerabilities = advisory.get("vulnerabilities", [])
        packages = []
        if isinstance(vulnerabilities, list):
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    continue
                package = vulnerability.get("package")
                if isinstance(package, dict):
                    packages.append({
                        "ecosystem": package.get("ecosystem"),
                        "name": package.get("name"),
                        "vulnerable_version_range": vulnerability.get(
                            "vulnerable_version_range"
                        ),
                        "first_patched_version": vulnerability.get(
                            "first_patched_version"
                        ),
                    })
        results.append({
            "ghsa_id": advisory.get("ghsa_id"),
            "cve_id": advisory.get("cve_id") or next(
                (value for value in cves if value), None
            ),
            "summary": advisory.get("summary"),
            "severity": advisory.get("severity"),
            "html_url": advisory.get("html_url"),
            "withdrawn_at": advisory.get("withdrawn_at"),
            "packages": packages,
        })
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ioc-github-advisories",
        description="Look up a CVE in GitHub's public advisory database.",
    )
    parser.add_argument("cve_id", help="CVE identifier, for example CVE-2021-44228")
    args = parser.parse_args(argv)
    try:
        advisories = lookup_advisories(args.cve_id)
    except AdvisoryLookupError as exc:
        print(f"advisory lookup failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"query": args.cve_id.upper(), "advisories": advisories}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
