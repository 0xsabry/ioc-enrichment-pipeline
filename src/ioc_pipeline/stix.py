"""STIX 2.1 bundle export and CSV export for extracted indicators.

Indicator types: extraction is unverified (offline regex only, no
reputation lookup), so every indicator is exported with
``indicator_types: ["unknown"]`` -- never ``"malicious-activity"``.
Calling an extracted string malicious would assert something this tool
has not checked.

Deterministic UUIDv5 strategy: each indicator id is
``indicator--uuid5(_NAMESPACE, "<type>:<value>")`` where ``_NAMESPACE``
is a fixed, project-specific UUID constant below and ``<value>`` is the
normalized (refanged) value. The bundle id is
``bundle--uuid5(_NAMESPACE, "bundle:" + ",".join(sorted(indicator ids)))``.
Identity therefore depends only on type+value: provenance, occurrence
counts and input file names do not change an indicator's id, and
re-running on the same input produces byte-identical output.

Timestamps: ``created``/``modified``/``valid_from`` all use the fixed
placeholder ``_FIXED_PLACEHOLDER_TIME``. It is deliberately NOT an
observation time and NOT the generation time; a fixed value keeps the
export deterministic and diffable. It is labelled as a placeholder in
every indicator description and in the ``x_timestamp_note`` custom
property so no consumer mistakes it for when the indicator was seen.

Provenance (source file, 1-based line, original-line excerpt) is carried
in each indicator's description and in the ``x_provenance`` custom
property, and in the CSV ``provenance`` column.
"""

from __future__ import annotations

import csv
import io
import uuid

from .extract import Indicator

# Fixed project namespace for UUIDv5 derivation (see module docstring).
# Changing it would change every exported id; do not regenerate it.
_NAMESPACE = uuid.UUID("6f1d2c3a-0000-4000-8000-000000000001")
_FIXED_PLACEHOLDER_TIME = "2026-01-01T00:00:00.000Z"
_TIMESTAMP_NOTE = (
    "created/modified/valid_from use a fixed placeholder timestamp "
    f"({_FIXED_PLACEHOLDER_TIME}) for deterministic output; it is not an "
    "observation time and not the generation time."
)

_PATTERN_TEMPLATES = {
    "ipv4": "[ipv4-addr:value = '{value}']",
    "ipv6": "[ipv6-addr:value = '{value}']",
    "domain": "[domain-name:value = '{value}']",
    "url": "[url:value = '{value}']",
    "email": "[email-addr:value = '{value}']",
    "md5": "[file:hashes.'MD5' = '{value}']",
    "sha1": "[file:hashes.'SHA-1' = '{value}']",
    "sha256": "[file:hashes.'SHA-256' = '{value}']",
}


def _escape_pattern_string(value: str) -> str:
    """Escape a value for a single-quoted STIX Pattern string constant."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def indicator_id(indicator: Indicator) -> str:
    digest = uuid.uuid5(_NAMESPACE, f"{indicator.type}:{indicator.value}")
    return f"indicator--{digest}"


def _provenance_text(indicator: Indicator) -> str:
    if not indicator.provenance:
        return "provenance: not recorded"
    entries = "; ".join(
        f"{entry.source}:{entry.line}: {entry.excerpt}"
        for entry in indicator.provenance)
    return f"provenance: {entries}"


def to_stix_bundle(indicators: list[Indicator]) -> dict:
    """Build a STIX 2.1 bundle with one Indicator object per indicator.

    All indicators are unverified extractions, hence
    ``indicator_types: ["unknown"]`` (see module docstring).
    """
    objects = []
    for indicator in indicators:
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id(indicator),
            "created": _FIXED_PLACEHOLDER_TIME,
            "modified": _FIXED_PLACEHOLDER_TIME,
            "name": f"{indicator.type}: {indicator.value}",
            "description": (
                "Unverified indicator extracted offline by "
                "ioc-enrichment-pipeline (no reputation check; not "
                "confirmed malicious); "
                f"classification={indicator.classification}, "
                f"occurrences={indicator.occurrences}. "
                f"{_provenance_text(indicator)}. {_TIMESTAMP_NOTE}"
            ),
            "indicator_types": ["unknown"],
            "pattern": _PATTERN_TEMPLATES[indicator.type].format(
                value=_escape_pattern_string(indicator.value)
            ),
            "pattern_type": "stix",
            "valid_from": _FIXED_PLACEHOLDER_TIME,
            "x_provenance": [
                {"source": entry.source, "line": entry.line,
                 "excerpt": entry.excerpt}
                for entry in indicator.provenance
            ],
            "x_timestamp_note": _TIMESTAMP_NOTE,
        })
    bundle_id = uuid.uuid5(
        _NAMESPACE, "bundle:" + ",".join(sorted(o["id"] for o in objects)))
    return {"type": "bundle", "id": f"bundle--{bundle_id}", "objects": objects}


def validate_stix_bundle(bundle: dict) -> list[str]:
    """Structural validation of the bundle (not full STIX schema validation)."""
    errors = []
    if bundle.get("type") != "bundle":
        errors.append("bundle.type must be 'bundle'")
    if not str(bundle.get("id", "")).startswith("bundle--"):
        errors.append("bundle.id must start with 'bundle--'")
    seen_ids = set()
    for obj in bundle.get("objects", []):
        for field_name in ("type", "spec_version", "id", "created", "modified",
                           "pattern", "pattern_type", "valid_from"):
            if field_name not in obj:
                errors.append(f"object missing {field_name}: {obj.get('id')}")
        if obj.get("spec_version") != "2.1":
            errors.append(f"spec_version is not 2.1: {obj.get('id')}")
        if obj.get("id") in seen_ids:
            errors.append(f"duplicate object id: {obj.get('id')}")
        seen_ids.add(obj.get("id"))
        pattern = obj.get("pattern", "")
        if not (pattern.startswith("[") and pattern.endswith("]")):
            errors.append(f"pattern not bracketed: {pattern!r}")
    return errors


def to_csv(indicators: list[Indicator]) -> str:
    """CSV export; the provenance column lists ``source:line: excerpt``
    for every recorded occurrence, separated by ``; ``."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value", "defanged", "classification",
                     "occurrences", "provenance"])
    for indicator in indicators:
        provenance = "; ".join(
            f"{entry.source}:{entry.line}: {entry.excerpt}"
            for entry in indicator.provenance)
        writer.writerow([indicator.type, indicator.value, indicator.defanged(),
                         indicator.classification, indicator.occurrences,
                         provenance])
    return buffer.getvalue()
