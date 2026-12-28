#!/usr/bin/env python3
"""Exercise race-package discovery, execution, and the CI aggregate boundary."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

SCRIPTS = Path(__file__).resolve().parent
HELPER = SCRIPTS / "race-packages.py"
WORKFLOW = SCRIPTS.parent / "workflows" / "ci.yml"
PACKAGES = [
    "example.test/project/zeta",
    "example.test/project/internal/pipeline",
    "example.test/project",
    "example.test/project/alpha",
]


class RacePackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = self.root / "calls.jsonl"
        self.response = self.root / "response.json"
        stub = self.root / "go"
        stub.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
with open(os.environ['CI_RACE_STUB_LOG'], 'a') as log:
    log.write(json.dumps(sys.argv[1:]) + '\\n')
response = json.loads(Path(os.environ['CI_RACE_STUB_RESPONSE']).read_text())
if sys.argv[1:] == ['list', './...']:
    sys.stdout.write(response['stdout'])
    sys.exit(response.get('list_exit', 0))
if sys.argv[1:2] == ['test']:
    sys.exit(response.get('test_exit', 0))
sys.exit(99)
""")
        stub.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                        CI_RACE_STUB_LOG=str(self.log), CI_RACE_STUB_RESPONSE=str(self.response))

    def invoke(self, group, packages=PACKAGES, **response):
        self.response.write_text(json.dumps({"stdout": "\n".join(packages) + "\n", **response}))
        self.log.unlink(missing_ok=True)
        result = subprocess.run([sys.executable, str(HELPER), group], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=30)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return result, calls

    def test_groups_execute_the_complete_disjoint_union_without_test_filters(self):
        executed = []
        for group, expected in (
            ("pipeline", ["example.test/project/internal/pipeline"]),
            ("other", ["example.test/project", "example.test/project/alpha", "example.test/project/zeta"]),
        ):
            with self.subTest(group=group):
                result, calls = self.invoke(group)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, [["list", "./..."], ["test", "-race", "-timeout=15m", *expected]])
                executed.extend(calls[1][3:])
        self.assertCountEqual(executed, PACKAGES)
        self.assertEqual(len(executed), len(set(executed)))

    def test_discovery_failures_never_reach_go_test_or_default_current_package(self):
        cases = {
            "failed_with_partial_stdout": {"list_exit": 1},
            "empty": {"stdout": ""},
            "blank_row": {"stdout": "\n" + "\n".join(PACKAGES) + "\n"},
            "duplicate": {"packages": PACKAGES + [PACKAGES[0]]},
            "missing_pipeline": {"packages": ["example.test/project", "example.test/project/pipeline"]},
            "multiple_pipeline": {"packages": PACKAGES + ["example.test/second/internal/pipeline"]},
            "empty_other": {"packages": ["example.test/project/internal/pipeline"]},
            "flag_injection": {"packages": PACKAGES + ["-run=SkipEverything"]},
            "whitespace": {"packages": PACKAGES + ["example.test/project/with space"]},
        }
        for case, response in cases.items():
            for group in ("pipeline", "other"):
                with self.subTest(case=case, group=group):
                    result, calls = self.invoke(group, **response)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(calls, [["list", "./..."]])

    def test_test_failure_propagates_without_retry(self):
        result, calls = self.invoke("pipeline", test_exit=23)
        self.assertEqual(result.returncode, 23)
        self.assertEqual(calls, [["list", "./..."], ["test", "-race", "-timeout=15m", PACKAGES[1]]])

    def test_invalid_group_cannot_supply_flags_or_trigger_discovery(self):
        result, calls = self.invoke("-run=SkipEverything")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_real_go_module_executes_each_group_once_under_the_race_detector(self):
        (self.root / "go.mod").write_text("module example.test/ci-harness\n\ngo 1.24.0\n")
        markers = self.root / "markers"
        markers.mkdir()
        for directory, name in (("internal/pipeline", "pipeline"), ("other", "other")):
            package = self.root / directory
            package.mkdir(parents=True)
            (package / "coverage_test.go").write_text(textwrap.dedent(f"""
                package {name}
                import ("os"; "path/filepath"; "testing")
                func TestCompleteGroup(t *testing.T) {{
                    f, err := os.OpenFile(filepath.Join(os.Getenv("CI_RACE_MARKERS"), "{name}"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
                    if err != nil {{ t.Fatal(err) }}
                    if err := f.Close(); err != nil {{ t.Fatal(err) }}
                }}
            """))
        # Use the real Go tool, not the command-boundary stub, with no external modules.
        env = dict(os.environ, GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local", CI_RACE_MARKERS=str(markers))
        for group in ("pipeline", "other"):
            result = subprocess.run([sys.executable, str(HELPER), group], cwd=self.root,
                                    env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(p.name for p in markers.iterdir()), ["other", "pipeline"])


class RaceWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW.read_text()
        self.jobs = dict(re.findall(r"(?ms)^  (\w+):\n(.*?)(?=^  \w+:\n|\Z)", self.workflow))

    def test_all_groups_keep_required_names_bounds_and_once_only_corpus(self):
        groups = []
        for job, block in self.jobs.items():
            selected = re.findall(r"python3 \.github/scripts/race-packages\.py (\w+)", block)
            if selected:
                groups.extend((job, group) for group in selected)
                self.assertIn("timeout-minutes: 25", block)
                self.assertIn("go mod download", block)
                self.assertIn("go mod verify", block)
                self.assertNotIn("continue-on-error:", block)
        self.assertCountEqual([group for _, group in groups], ["pipeline", "other"])
        self.assertEqual(len({job for job, _ in groups}), 2)
        self.assertIn("name: Race tests and quality corpus", self.jobs["race"])
        self.assertIn("name: Go checks", self.jobs["go"])
        self.assertEqual(self.workflow.count("go test -count=1 ./internal/eval -run '^TestEvalGate$'"), 1)
        self.assertEqual(self.workflow.count("python3 .github/scripts/test-release-attestation-retry.py"), 1)
        self.assertEqual(self.workflow.count("python3 .github/scripts/test-race-packages.py"), 1)

    def test_aggregate_requires_success_from_every_race_and_existing_go_job(self):
        aggregate = self.jobs["go"]
        self.assertIn("if: always()", aggregate)
        needs = re.search(r"needs: \[([^\]]+)\]", aggregate)
        self.assertIsNotNone(needs)
        dependencies = [name.strip() for name in needs.group(1).split(",")]
        race_jobs = [job for job, block in self.jobs.items() if "python3 .github/scripts/race-packages.py " in block]
        self.assertEqual(len(race_jobs), 2)
        self.assertCountEqual(dependencies, [*race_jobs, "lint", "package_checks"])
        bindings = dict(re.findall(r"(?m)^          ([A-Z_]+): \$\{\{ needs\.(\w+)\.result \}\}", aggregate))
        self.assertCountEqual(bindings.values(), dependencies)
        body = re.search(r"(?m)^        run: \|\n((?:^          .*\n)+)", aggregate)
        self.assertIsNotNone(body)
        command = textwrap.dedent(body.group(1))
        success = {variable: "success" for variable in bindings}
        self.assertEqual(subprocess.run(["bash", "-e", "-c", command], env=success).returncode, 0)
        for variable in bindings:
            for failure in ("failure", "cancelled", "skipped", "", "unknown"):
                with self.subTest(variable=variable, result=failure):
                    self.assertNotEqual(subprocess.run(["bash", "-e", "-c", command],
                                                       env={**success, variable: failure}).returncode, 0)


if __name__ == "__main__":
    unittest.main()
