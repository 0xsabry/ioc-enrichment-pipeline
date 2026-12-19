"""Extract and normalize indicators of compromise from unstructured text.

Handles defanged indicators (``hxxp://``, ``evil[.]com``, ``1.2.3[.]4``,
``user[@]example.com``) by refanging before extraction, validates IPv4
octets and IPv6 addresses, rejects common false positives (version strings,
file names that look like domains), deduplicates, and classifies each
indicator.
Fully offline: no DNS, no reputation lookups, no network calls.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_URL = re.compile(
    r"https?://(?:\[[0-9a-f:.%]+\](?::\d+)?(?:[/?#][^\s\"'<>()\]]*)?"
    r"|[^\s\"'<>()\]]+)",
    re.IGNORECASE,
)
_EMAIL = re.compile(
    r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~%-]+@"
    r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:.]{2,}(?![0-9A-Fa-f:])")
_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|info|biz|xyz|top|club|online|site|ru|su|cn|tk|ml|ga|cf|example|"
    r"eg|sa|ae|uk|de|fr|nl|me|co|app|dev|gov|edu|mil|int|"
    r"xn--[a-zA-Z0-9-]{2,59})\b",
    re.IGNORECASE,
)
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")

# Extensions that make a dotted token a file name, not a domain.
_FILE_EXTENSIONS = {"exe", "dll", "pdf", "docx", "xlsx", "zip", "txt", "log",
                    "ps1", "bat", "sh", "png", "jpg", "csv", "json", "yml"}


@dataclass(frozen=True, order=True)
class Provenance:
    """Where one occurrence was seen: source file, 1-based line, excerpt.

    The excerpt is the original (still-defanged) source line, stripped and
    capped at 200 characters. Provenance is evidence for a human reviewer;
    it does not verify that the indicator is malicious.
    """

    source: str
    line: int
    excerpt: str


@dataclass(frozen=True)
class Indicator:
    """One normalized, unverified indicator with provenance."""

    type: str            # ipv4 | domain | url | email | md5 | sha1 | sha256
    value: str           # normalized (refanged, lower-cased where apt)
    classification: str  # e.g. public/private/reserved for IPs, else "n/a"
    occurrences: int = 1
    provenance: tuple[Provenance, ...] = ()

    def defanged(self) -> str:
        """Safe-to-share rendering of the indicator."""
        value = re.sub(
            r"^https?://",
            lambda match: (
                "hxxps://" if match.group(0).lower().startswith("https")
                else "hxxp://"
            ),
            self.value,
            flags=re.IGNORECASE,
        )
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


def _normalize_ipv6(value: str) -> tuple[str, str] | None:
    """Return a canonical IPv6 indicator and conservative address class."""
    try:
        address = ipaddress.IPv6Address(value)
    except ipaddress.AddressValueError:
        return None
    if address in ipaddress.IPv6Network("2001:db8::/32"):
        classification = "documentation"
    elif (address.is_loopback or address.is_link_local or address.is_multicast
          or address.is_unspecified or address.is_reserved):
        classification = "reserved"
    elif address.is_private:
        classification = "private"
    elif address.is_global:
        classification = "public"
    else:
        classification = "reserved"
    # ipaddress preserves dotted notation for IPv4-mapped IPv6. Canonicalize
    # all 128 bits as hexadecimal so equivalent spellings deduplicate.
    groups = [
        f"{int.from_bytes(address.packed[index:index + 2], 'big'):x}"
        for index in range(0, 16, 2)
    ]
    best_start, best_length = -1, 1
    index = 0
    while index < len(groups):
        if groups[index] != "0":
            index += 1
            continue
        end = index
        while end < len(groups) and groups[end] == "0":
            end += 1
        if end - index > best_length:
            best_start, best_length = index, end - index
        index = end
    if best_start < 0:
        normalized = ":".join(groups)
    else:
        left = ":".join(groups[:best_start])
        right = ":".join(groups[best_start + best_length:])
        normalized = f"{left}::{right}"
    return normalized, classification


def _is_plausible_domain(value: str) -> bool:
    labels = value.lower().split(".")
    if labels[-1] in _FILE_EXTENSIONS:
        return False
    if all(label.isdigit() for label in labels):  # version string like 4.14.4
        return False
    return len(labels) >= 2 and all(labels)


def _normalize_domain(value: str) -> str | None:
    """Return a validated, lower-case IDNA ASCII domain or ``None``."""
    try:
        normalized = value.rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    labels = normalized.split(".")
    if (len(normalized) > 253 or len(labels) < 2
            or any(not label or len(label) > 63
                   or label.startswith("-") or label.endswith("-")
                   for label in labels)):
        return None
    return normalized


def extract_indicators(text: str, source: str = "<inline>") -> list[Indicator]:
    """Extract, normalize, deduplicate and classify indicators in ``text``.

    ``source`` labels provenance (usually the input file path as given on
    the command line). Every occurrence records its source file, 1-based
    line number and the original line as excerpt; identical provenance
    entries are deduplicated and sorted, so output stays deterministic.

    Order of extraction matters: URLs and emails first (their hosts are
    also recorded as indicators), IPv6 before IPv4 to avoid counting the
    embedded IPv4 part of an IPv4-mapped address twice, and hashes
    longest-first so a SHA-256 is never also counted as MD5/SHA-1 fragments.
    Extraction is unverified: no reputation or maliciousness judgement is
    made.
    """
    refanged = refang(text)
    original_lines = text.splitlines()
    found: dict[tuple[str, str], dict] = {}

    def provenance_at(offset: int) -> Provenance:
        line_no = refanged.count("\n", 0, offset) + 1
        excerpt = ""
        if 1 <= line_no <= len(original_lines):
            excerpt = original_lines[line_no - 1].strip()[:200]
        return Provenance(source=source, line=line_no, excerpt=excerpt)

    def add(type_: str, value: str, offset: int) -> None:
        entry = found.setdefault((type_, value), {"count": 0, "provenance": set()})
        entry["count"] += 1
        entry["provenance"].add(provenance_at(offset))

    consumed_spans: list[tuple[int, int]] = []

    for match in _URL.finditer(refanged):
        url = match.group(0).rstrip(".,;:!?")
        add("url", url, match.start())
        consumed_spans.append(match.span())
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if not host:
            continue
        if _IPV4.fullmatch(host):
            if _classify_ip(host):
                add("ipv4", host, match.start())
        elif ipv6 := _normalize_ipv6(host):
            add("ipv6", ipv6[0], match.start())
        elif _is_plausible_domain(host):
            domain = _normalize_domain(host)
            if domain:
                add("domain", domain, match.start())

    for match in _EMAIL.finditer(refanged):
        add("email", match.group(0).lower(), match.start())
        consumed_spans.append(match.span())

    for match in _IPV6_CANDIDATE.finditer(refanged):
        if any(start <= match.start() < end for start, end in consumed_spans):
            continue
        candidate = match.group(0).rstrip(".,;!?")
        if ipv6 := _normalize_ipv6(candidate):
            add("ipv6", ipv6[0], match.start())
            consumed_spans.append(match.span())

    hash_spans: list[tuple[int, int]] = []
    for type_, pattern in (("sha256", _SHA256), ("sha1", _SHA1), ("md5", _MD5)):
        for match in pattern.finditer(refanged):
            if any(start <= match.start() < end for start, end in hash_spans):
                continue
            add(type_, match.group(0).lower(), match.start())
            hash_spans.append(match.span())

    for match in _IPV4.finditer(refanged):
        value = match.group(0)
        # Skip IPs already counted as part of a URL host.
        if any(start <= match.start() < end for start, end in consumed_spans):
            continue
        if _classify_ip(value) is not None:
            add("ipv4", value, match.start())

    for match in _DOMAIN.finditer(refanged):
        if any(start <= match.start() < end for start, end in consumed_spans):
            continue
        value = match.group(0).rstrip(".")
        if _is_plausible_domain(value):
            domain = _normalize_domain(value)
            if domain:
                add("domain", domain, match.start())

    indicators = []
    for (type_, value), entry in sorted(found.items()):
        classification = (
            _classify_ip(value) if type_ == "ipv4"
            else _normalize_ipv6(value)[1] if type_ == "ipv6"
            else "n/a"
        )
        indicators.append(Indicator(
            type_, value, classification or "n/a", entry["count"],
            tuple(sorted(entry["provenance"])),
        ))
    return indicators


def merge_indicators(groups: list[list[Indicator]]) -> list[Indicator]:
    """Merge per-file extraction results, summing counts and provenance.

    Provenance entries are deduplicated and sorted by (source, line,
    excerpt), so merging the same files in the same order is deterministic.
    """
    merged: dict[tuple[str, str], dict] = {}
    for group in groups:
        for indicator in group:
            entry = merged.setdefault(
                (indicator.type, indicator.value),
                {"classification": indicator.classification, "count": 0,
                 "provenance": set()})
            entry["count"] += indicator.occurrences
            entry["provenance"].update(indicator.provenance)
    return [
        Indicator(type_, value, entry["classification"], entry["count"],
                  tuple(sorted(entry["provenance"])))
        for (type_, value), entry in sorted(merged.items())
    ]
