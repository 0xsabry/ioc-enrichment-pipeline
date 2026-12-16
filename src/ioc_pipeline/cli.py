"""CLI: ``python -m ioc_pipeline.cli INPUT... [--out DIR]``.

Reads one or more text files, extracts indicators across all of them,
and writes ``indicators.stix.json`` + ``indicators.csv``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .extract import extract_indicators, merge_indicators
from .stix import to_csv, to_stix_bundle, validate_stix_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ioc-pipeline",
        description="Extract IOCs from text files; export STIX 2.1 + CSV (offline).",
    )
    parser.add_argument("inputs", nargs="+", help="Text/report files to scan")
    parser.add_argument("--out", default=".", help="Output directory (default: .)")
    args = parser.parse_args(argv)

    # Extract per file so provenance keeps the real source file and the
    # line number within that file (not a synthetic joined document).
    indicators = merge_indicators([
        extract_indicators(Path(path).read_text(encoding="utf-8"), source=path)
        for path in args.inputs
    ])
    bundle = to_stix_bundle(indicators)
    errors = validate_stix_bundle(bundle)
    if errors:
        for error in errors:
            print(f"STIX VALIDATION ERROR: {error}", file=sys.stderr)
        return 1

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "indicators.stix.json").write_text(
        json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    (out_dir / "indicators.csv").write_text(to_csv(indicators), encoding="utf-8")

    by_type: dict[str, int] = {}
    for indicator in indicators:
        by_type[indicator.type] = by_type.get(indicator.type, 0) + 1
    print(f"indicators extracted: {len(indicators)} {by_type}")
    for indicator in indicators:
        print(f"  {indicator.type:7} {indicator.defanged()} "
              f"[{indicator.classification}] x{indicator.occurrences}")
    print(f"STIX bundle written: {out_dir / 'indicators.stix.json'} "
          f"({len(bundle['objects'])} objects, validation passed)")
    print(f"CSV written: {out_dir / 'indicators.csv'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
