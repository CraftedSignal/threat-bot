#!/usr/bin/env python3
"""Verify the recorded public site source adoption and its reviewed derivatives."""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[2]
manifest = json.loads((root / "site/UPSTREAM.json").read_text())
assert manifest["revision"] == "e78ae8f01ffe08b8182d2add37be5fb6607a4680"
changes = manifest["derivative_changes"]
seen = set()
for entry in manifest["included"]:
    name = entry["path"]
    assert name.startswith("site/") and ".." not in Path(name).parts
    assert name not in seen, f"duplicate source path: {name}"
    seen.add(name)
    path = root / name
    assert path.is_file() and not path.is_symlink(), f"missing source: {name}"
    change = changes.get(name)
    if change:
        assert change["reason"].strip(), f"missing derivative reason: {name}"
    expected = change["sha256"] if change else entry["sha256"]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, name
assert set(changes) <= seen, "derivative entry does not refer to adopted source"
print(f"Verified {len(seen)} public upstream files and {len(changes)} recorded derivatives")
