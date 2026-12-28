#!/usr/bin/env python3
"""Run one complete race-test group from a validated, authoritative go list."""
import re
import subprocess
import sys


def partition_packages(output: str) -> dict[str, list[str]]:
    packages = output.splitlines()
    if not packages or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~+/-]*", p) for p in packages):
        raise ValueError("empty or invalid package discovery")
    complete = set(packages)
    if len(complete) != len(packages):
        raise ValueError("duplicate package discovery")
    pipeline = {p for p in complete if p.endswith("/internal/pipeline")}
    if len(pipeline) != 1:
        raise ValueError("expected exactly one pipeline package")
    other = complete - pipeline
    if not other or pipeline & other or pipeline | other != complete:
        raise ValueError("incomplete or overlapping package groups")
    return {"pipeline": sorted(pipeline), "other": sorted(other)}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("pipeline", "other"):
        print("usage: race-packages.py {pipeline|other}", file=sys.stderr)
        return 2
    # Check discovery's exit status before accepting any partial stdout. Avoid
    # shell pipelines/process substitution that can hide a go-list failure.
    discovered = subprocess.run(["go", "list", "./..."], stdout=subprocess.PIPE, text=True)
    if discovered.returncode != 0:
        return discovered.returncode
    try:
        groups = partition_packages(discovered.stdout)
    except ValueError as error:
        print(f"race package selection failed: {error}", file=sys.stderr)
        return 1
    selected = groups[argv[1]]
    print(f"Race packages: {len(groups['pipeline'])} pipeline + {len(groups['other'])} other; running {argv[1]}", flush=True)
    return subprocess.run(["go", "test", "-race", "-timeout=15m", *selected]).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv))
