"""Extract and normalize indicators of compromise from unstructured text.

Handles defanged indicators (``hxxp://``, ``evil[.]com``, ``1.2.3[.]4``,
``user[@]example.com``) by refanging before extraction, validates IPv4
octets, rejects common false positives (version strings, file names that
look like domains), deduplicates, and classifies each indicator.
Fully offline: no DNS, no reputation lookups, no network calls.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|info|biz|xyz|top|club|online|site|ru|su|cn|tk|ml|ga|cf|"
    r"eg|sa|ae|uk|de|fr|nl|me|co|app|dev|gov|edu|mil|int)\b",
    re.IGNORECASE,
)
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")

# Extensions that make a dotted token a file name, not a domain.
_FILE_EXTENSIONS = {"exe", "dll", "pdf", "docx", "xlsx", "zip", "txt", "log",
                    "ps1", "bat", "sh", "png", "jpg", "csv", "json", "yml"}


@dataclass(frozen=True)
class Indicator:
    """One normalized indicator."""

    type: str            # ipv4 | domain | url | email | md5 | sha1 | sha256
    value: str           # normalized (refanged, lower-cased where apt)
    classification: str  # e.g. public/private/reserved for IPs, else "n/a"
    occurrences: int = 1

    def defanged(self) -> str:
        """Safe-to-share rendering of the indicator."""
        value = self.value.replace("http://", "hxxp://").replace("https://", "hxxps://")
        return value.replace(".", "[.]").replace("@", "[@]")


def refang(text: str) -> str:
    """Turn defanged text back into extractable form."""
    text = re.sub(r"hxxps?://", lambda m: m.group(0).replace("hxxp", "http"),
                  text, flags=re.IGNORECASE)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    text = text.replace("[@]", "@").replace("(@)", "@")
    text = re.sub(r"\s*\[\s*dot\s*\]\s*", ".", text, flags=re.IGNORECASE)
    return text


def _classify_ip(value: str) -> str | None:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None
    # RFC 5737 documentation ranges first: ipaddress flags them as private
    # on some Python versions, and sample data should read honestly.
    if ".".join(value.split(".")[:3]) in {"192.0.2", "198.51.100", "203.0.113"}:
        return "documentation"
    if address.is_loopback or address.is_link_local or address.is_reserved:
        return "reserved"
    if address.is_private:
        return "private"
    return "public"


def _is_plausible_domain(value: str) -> bool:
    labels = value.lower().split(".")
    if labels[-1] in _FILE_EXTENSIONS:
        return False
    if all(label.isdigit() for label in labels):  # version string like 4.14.4
        return False
    return len(labels) >= 2 and all(labels)


def extract_indicators(text: str) -> list[Indicator]:
    """Extract, normalize, deduplicate and classify indicators in ``text``.

    Order of extraction matters: URLs and emails first (their hosts are
    also recorded as domains), hashes longest-first so a SHA-256 is never
    also counted as MD5/SHA-1 fragments.
    """
    refanged = refang(text)
    found: dict[tuple[str, str], int] = {}

    def add(type_: str, value: str) -> None:
        found[(type_, value)] = found.get((type_, value), 0) + 1

    consumed_spans: list[tuple[int, int]] = []

    for match in _URL.finditer(refanged):
        url = match.group(0).rstrip(".,;:!?")
        add("url", url)
        consumed_spans.append(match.span())
        host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/")[0]
        host = host.split(":")[0].lower()
        if _IPV4.fullmatch(host):
            if _classify_ip(host):
                add("ipv4", host)
        elif _is_plausible_domain(host):
            add("domain", host)

    for match in _EMAIL.finditer(refanged):
        add("email", match.group(0).lower())
        consumed_spans.append(match.span())

    hash_spans: list[tuple[int, int]] = []
    for type_, pattern in (("sha256", _SHA256), ("sha1", _SHA1), ("md5", _MD5)):
        for match in pattern.finditer(refanged):
            if any(start <= match.start() < end for start, end in hash_spans):
                continue
            add(type_, match.group(0).lower())
            hash_spans.append(match.span())

    for match in _IPV4.finditer(refanged):
        value = match.group(0)
        # Skip IPs already counted as part of a URL host.
        if any(start <= match.start() < end for start, end in consumed_spans):
            continue
        if _classify_ip(value) is not None:
            add("ipv4", value)

    for match in _DOMAIN.finditer(refanged):
        if any(start <= match.start() < end for start, end in consumed_spans):
            continue
        value = match.group(0).lower().rstrip(".")
        if _is_plausible_domain(value):
            add("domain", value)

    indicators = []
    for (type_, value), count in sorted(found.items()):
        classification = _classify_ip(value) if type_ == "ipv4" else "n/a"
        indicators.append(Indicator(type_, value, classification or "n/a", count))
    return indicators
