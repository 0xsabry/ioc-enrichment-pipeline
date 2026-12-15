"""STIX 2.1 bundle export and CSV export for extracted indicators.

IDs are deterministic UUIDv5 values derived from type+value, so re-running
the pipeline on the same input produces byte-identical output (diffable in
review). Timestamps use a fixed epoch placeholder with a note, rather than
pretending to know when an indicator was first observed.
"""

from __future__ import annotations

import csv
import io
import uuid

from .extract import Indicator

_NAMESPACE = uuid.UUID("6f1d2c3a-0000-4000-8000-000000000001")
_PLACEHOLDER_TIME = "2026-01-01T00:00:00.000Z"

_PATTERN_TEMPLATES = {
    "ipv4": "[ipv4-addr:value = '{value}']",
    "domain": "[domain-name:value = '{value}']",
    "url": "[url:value = '{value}']",
    "email": "[email-addr:value = '{value}']",
    "md5": "[file:hashes.'MD5' = '{value}']",
    "sha1": "[file:hashes.'SHA-1' = '{value}']",
    "sha256": "[file:hashes.'SHA-256' = '{value}']",
}


def indicator_id(indicator: Indicator) -> str:
    digest = uuid.uuid5(_NAMESPACE, f"{indicator.type}:{indicator.value}")
    return f"indicator--{digest}"


def to_stix_bundle(indicators: list[Indicator]) -> dict:
    """Build a STIX 2.1 bundle with one Indicator object per indicator."""
    objects = []
    for indicator in indicators:
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id(indicator),
            "created": _PLACEHOLDER_TIME,
            "modified": _PLACEHOLDER_TIME,
            "name": f"{indicator.type}: {indicator.value}",
            "description": (
                f"Extracted offline by ioc-enrichment-pipeline; "
                f"classification={indicator.classification}, "
                f"occurrences={indicator.occurrences}. "
                "Timestamps are placeholders, not observation times."
            ),
            "indicator_types": ["malicious-activity"],
            "pattern": _PATTERN_TEMPLATES[indicator.type].format(value=indicator.value),
            "pattern_type": "stix",
            "valid_from": _PLACEHOLDER_TIME,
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
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value", "defanged", "classification", "occurrences"])
    for indicator in indicators:
        writer.writerow([indicator.type, indicator.value, indicator.defanged(),
                         indicator.classification, indicator.occurrences])
    return buffer.getvalue()
