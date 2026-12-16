#!/usr/bin/env python3
"""Validate a STIX bundle with the real stix2 library (pip install stix2).

Optional verification tool only: the pipeline itself is stdlib-only and
does not import stix2. allow_custom=True because indicators carry the
x_provenance / x_timestamp_note custom properties.

Usage: python3 tools/validate_stix.py out/indicators.stix.json
"""
import sys

import stix2

bundle = stix2.parse(open(sys.argv[1], encoding="utf-8").read(), allow_custom=True)
print(f"stix2 {stix2.__version__}: parsed {type(bundle).__name__} with {len(bundle.objects)} objects")
for obj in bundle.objects:
    print(obj.type, obj.id, getattr(obj, "pattern", ""))
