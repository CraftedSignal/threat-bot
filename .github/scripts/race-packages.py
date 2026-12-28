#!/usr/bin/env python3
"""Run one complete race-test group from a validated, authoritative go list."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MAX_NAMES = 4096
MAX_NAME_LENGTH = 256
MAX_EVENT_BYTES = 1024 * 1024
MAX_RECEIPT_BYTES = 8 * 1024 * 1024
DISCOVERY_PATTERN = "^(Test|Fuzz|Example)"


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


class GoEvents:
    """Consume native go-test JSON; never parse Go source or subtest names."""

    def __init__(self, package, discovery=False, expected=()):
        self.package = package
        self.discovery = discovery
        self.expected = set(expected)
        self.names = set()
        self.ran = set()
        self.passed = set()
        self.skipped = set()
        self.started = False
        self.terminal = None
        self.invalid = False

    def accept(self, line):
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            self.invalid = True
            return
        if not isinstance(event, dict) or event.get("Package") != self.package or self.terminal is not None:
            self.invalid = True
            return
        action, name = event.get("Action"), event.get("Test")
        if name is not None:
            if self.discovery or not isinstance(name, str) or name.split("/", 1)[0] not in self.expected:
                self.invalid = True
                return
            # Exact top-level -run alternatives leave all child subtests and fuzz
            # seed execution to Go. The receipt contains only discovered names.
            if "/" not in name:
                if action == "run":
                    self.invalid |= name in self.ran
                    self.ran.add(name)
                elif action in ("pass", "skip"):
                    self.invalid |= name not in self.ran or name in self.passed or name in self.skipped
                    (self.passed if action == "pass" else self.skipped).add(name)
                elif action not in ("output", "pause", "cont"):
                    self.invalid = True
            return
        if action == "start":
            self.invalid |= self.started
            self.started = True
        elif action in ("pass", "fail", "skip"):
            self.terminal = action
        elif action == "output" and isinstance(event.get("Output"), str):
            if self.discovery:
                for output in event["Output"].splitlines():
                    if output.startswith(("Test", "Fuzz", "Example")) and output.isidentifier() and len(output) <= MAX_NAME_LENGTH:
                        if output in self.names or len(self.names) >= MAX_NAMES:
                            self.invalid = True
                        else:
                            self.names.add(output)
                    elif output.split()[:2] != ["ok", self.package]:
                        self.invalid = True
        else:
            self.invalid = True

    def complete(self):
        return (not self.invalid and self.started and self.terminal == "pass" and
                (self.discovery or self.ran == self.expected == (self.passed | self.skipped)))


def go_json(arguments, events):
    # Native go test retains its package-directory semantics. Bound individual
    # JSON records; test output is streamed, never stored in the coverage receipt.
    with subprocess.Popen(["go", *arguments], stdout=subprocess.PIPE, text=True) as child:
        while line := child.stdout.readline(MAX_EVENT_BYTES + 1):
            sys.stdout.write(line)
            sys.stdout.flush()
            if len(line.encode()) > MAX_EVENT_BYTES:
                events.invalid = True
            else:
                events.accept(line)
        return child.wait()


def write_receipt(path, receipt):
    payload = json.dumps(receipt, sort_keys=True, indent=2) + "\n"
    if len(payload.encode()) > MAX_RECEIPT_BYTES:
        raise ValueError("coverage receipt exceeds bound")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write(payload)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def pipeline_race(package, path, receipt):
    discovery = GoEvents(package, discovery=True)
    code = go_json(["test", "-json", "-race", "-timeout=15m", "-list", DISCOVERY_PATTERN, package], discovery)
    names = sorted(discovery.names)
    if code or not discovery.complete() or len(names) < 2:
        receipt.update(status="failed", discovery_status="failed", error="test_discovery_failed")
        write_receipt(path, receipt)
        return code or 1
    # Benchmarks are deliberately absent: baseline go test does not run them.
    # Alternating the complete sorted native listing uses no test-name heuristics.
    partitions = [names[::2], names[1::2]]
    if set(partitions[0]) & set(partitions[1]) or sorted(partitions[0] + partitions[1]) != names:
        raise ValueError("incomplete or overlapping test partitions")
    receipt.update(discovered=names, discovery_status="passed", partitions=[
        {"names": selected, "status": "not_run", "exit_code": None, "ran": [], "passed": [], "skipped": []} for selected in partitions
    ])
    for partition in receipt["partitions"]:
        partition["status"] = "running"
        write_receipt(path, receipt)
        selected = partition["names"]
        events = GoEvents(package, expected=selected)
        pattern = "^(" + "|".join(selected) + ")$"
        code = go_json(["test", "-json", "-race", "-timeout=15m", "-count=1", "-run", pattern, package], events)
        complete = code == 0 and events.complete()
        partition.update(status="passed" if complete else "failed", exit_code=code,
                         ran=sorted(events.ran), passed=sorted(events.passed), skipped=sorted(events.skipped))
        if not complete:
            receipt.update(status="failed", error="child_failed" if code else "execution_coverage_failed")
            write_receipt(path, receipt)
            return code or 1
        write_receipt(path, receipt)
    receipt.update(status="passed", coverage_complete=True)
    write_receipt(path, receipt)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("pipeline", "other"):
        print("usage: race-packages.py {pipeline|other}", file=sys.stderr)
        return 2
    receipt = {"schema_version": 1, "status": "pending", "package": None, "discovery_status": "pending",
               "discovered": [], "partitions": [], "coverage_complete": False}
    try:
        path = None
        if argv[1] == "pipeline":
            path = Path(os.environ["CI_RACE_COVERAGE_RECEIPT"])
            write_receipt(path, receipt)
        # Check discovery's exit status before accepting any partial stdout.
        discovered = subprocess.run(["go", "list", "./..."], stdout=subprocess.PIPE, text=True)
        if discovered.returncode != 0:
            if path is not None:
                receipt.update(status="failed", error="package_discovery_failed")
                write_receipt(path, receipt)
            return discovered.returncode
        groups = partition_packages(discovered.stdout)
        selected = groups[argv[1]]
        print(f"Race packages: {len(groups['pipeline'])} pipeline + {len(groups['other'])} other; running {argv[1]}", flush=True)
        if path is not None:
            receipt["package"] = selected[0]
            return pipeline_race(selected[0], path, receipt)
        return subprocess.run(["go", "test", "-race", "-timeout=15m", *selected]).returncode
    except (KeyError, OSError, ValueError):
        receipt.update(status="failed", error="invalid_discovery_or_receipt")
        if path is not None:
            try:
                write_receipt(path, receipt)
            except (OSError, ValueError):
                pass
        print("race package discovery, coverage, or receipt failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
