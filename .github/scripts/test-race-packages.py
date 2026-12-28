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
PIPELINE = PACKAGES[1]
NAMES = ["TestDelta", "ExampleGamma", "TestAlpha", "FuzzBeta"]
PARTITIONS = [["ExampleGamma", "TestAlpha"], ["FuzzBeta", "TestDelta"]]


def events(names, discovery=False):
    result = [{"Action": "start", "Package": PIPELINE}]
    for name in names:
        if discovery:
            result.append({"Action": "output", "Package": PIPELINE, "Output": name + "\n"})
        else:
            result.extend({"Action": action, "Package": PIPELINE, "Test": name} for action in ("run", "pass"))
    if discovery:
        result.append({"Action": "output", "Package": PIPELINE, "Output": "ok\t" + PIPELINE + "\t1.000s\n"})
    result.append({"Action": "pass", "Package": PIPELINE})
    return "".join(json.dumps(event) + "\n" for event in result)


def pipeline_commands():
    return [
        ["test", "-json", "-race", "-timeout=15m", "-list", "^(Test|Fuzz|Example)", PIPELINE],
        ["test", "-json", "-race", "-timeout=15m", "-count=1", "-run", "^(ExampleGamma|TestAlpha)$", PIPELINE],
        ["test", "-json", "-race", "-timeout=15m", "-count=1", "-run", "^(FuzzBeta|TestDelta)$", PIPELINE],
    ]


class RacePackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = self.root / "calls.jsonl"
        self.response = self.root / "response.json"
        self.receipt = self.root / "coverage.json"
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
    if '-list' in sys.argv:
        sys.stdout.write(response['discovery_stdout'])
        sys.exit(response.get('discovery_exit', 0))
    if '-run' in sys.argv:
        calls = [json.loads(line) for line in Path(os.environ['CI_RACE_STUB_LOG']).read_text().splitlines()]
        index = sum('-run' in call for call in calls) - 1
        child = response['children'][index]
        sys.stdout.write(child['stdout'])
        sys.exit(child.get('exit', response.get('test_exit', 0)))
    sys.exit(response.get('test_exit', 0))
sys.exit(99)
""")
        stub.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                        CI_RACE_STUB_LOG=str(self.log), CI_RACE_STUB_RESPONSE=str(self.response),
                        CI_RACE_COVERAGE_RECEIPT=str(self.receipt))

    def invoke(self, group, packages=PACKAGES, **response):
        self.response.write_text(json.dumps({"stdout": "\n".join(packages) + "\n",
                                           "discovery_stdout": events(NAMES, discovery=True),
                                           "children": [{"stdout": events(names)} for names in PARTITIONS], **response}))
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
                if group == "pipeline":
                    self.assertEqual(calls, [["list", "./..."], *pipeline_commands()])
                    executed.extend(expected)
                else:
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
        self.assertEqual(calls, [["list", "./..."], *pipeline_commands()[:2]])
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual(receipt["status"], "failed")
        self.assertEqual([part["status"] for part in receipt["partitions"]], ["failed", "not_run"])

    def test_native_discovery_failures_never_execute_a_partition(self):
        cases = {
            "failed_partial": {"discovery_exit": 17},
            "empty": {"discovery_stdout": events([], discovery=True)},
            "single": {"discovery_stdout": events(["TestOnly"], discovery=True)},
            "duplicate": {"discovery_stdout": events(NAMES + [NAMES[0]], discovery=True)},
            "malformed_json": {"discovery_stdout": "not json\n"},
            "unknown_output": {"discovery_stdout": events(NAMES, discovery=True).replace("TestDelta\\n", "unrecognized output\\n")},
            "invalid_name": {"discovery_stdout": events(NAMES + ["TestBad/name"], discovery=True)},
            "wrong_package": {"discovery_stdout": events(NAMES, discovery=True).replace(PIPELINE, "example.test/foreign")},
            "no_terminal": {"discovery_stdout": events(NAMES, discovery=True).rsplit('\n', 2)[0] + '\n'},
            "too_many": {"discovery_stdout": events([f"TestItem{i}" for i in range(4097)], discovery=True)},
            "too_long": {"discovery_stdout": events(["Test" + "x" * 256, "TestOther"], discovery=True)},
        }
        for case, response in cases.items():
            with self.subTest(case=case):
                result, calls = self.invoke("pipeline", **response)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [["list", "./..."], pipeline_commands()[0]])
                self.assertEqual(json.loads(self.receipt.read_text())["status"], "failed")

    def test_zero_exit_with_incomplete_or_invalid_execution_fails_coverage(self):
        valid = events(PARTITIONS[0])
        cases = {
            "missing_run": valid.replace(json.dumps({"Action": "run", "Package": PIPELINE, "Test": "TestAlpha"}) + '\n', ''),
            "missing_pass": valid.replace(json.dumps({"Action": "pass", "Package": PIPELINE, "Test": "TestAlpha"}) + '\n', ''),
            "duplicate_run": valid + json.dumps({"Action": "run", "Package": PIPELINE, "Test": "TestAlpha"}) + '\n',
            "unexpected_test": events(PARTITIONS[0] + ["TestUnexpected"]),
            "wrong_package": valid.replace(PIPELINE, "example.test/foreign"),
            "malformed": valid + 'not json\n',
        }
        for case, stdout in cases.items():
            with self.subTest(case=case):
                result, calls = self.invoke("pipeline", children=[{"stdout": stdout}, {"stdout": events(PARTITIONS[1])}])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [["list", "./..."], *pipeline_commands()[:2]])
                receipt = json.loads(self.receipt.read_text())
                self.assertEqual(receipt["status"], "failed")
                self.assertEqual(receipt["partitions"][1]["status"], "not_run")

    def test_native_skip_is_an_explicit_terminal_and_never_reported_as_pass(self):
        skipped = events(PARTITIONS[0]).replace('"pass", "Package": "' + PIPELINE + '", "Test": "TestAlpha"',
                                              '"skip", "Package": "' + PIPELINE + '", "Test": "TestAlpha"')
        result, _ = self.invoke("pipeline", children=[{"stdout": skipped}, {"stdout": events(PARTITIONS[1])}])
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual(receipt["status"], "passed")
        self.assertEqual(receipt["partitions"][0]["passed"], ["ExampleGamma"])
        self.assertEqual(receipt["partitions"][0]["skipped"], ["TestAlpha"])
        self.assertTrue(receipt["coverage_complete"])

    def test_receipt_proves_exact_disjoint_complete_execution(self):
        result, calls = self.invoke("pipeline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.receipt.is_file(), "pipeline execution did not produce its coverage receipt")
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual(receipt["status"], "passed")
        self.assertEqual(receipt["discovered"], ["ExampleGamma", "FuzzBeta", "TestAlpha", "TestDelta"])
        self.assertEqual([part["names"] for part in receipt["partitions"]], PARTITIONS)
        for part in receipt["partitions"]:
            self.assertEqual(part["status"], "passed")
            self.assertEqual(part["ran"], part["names"])
            self.assertEqual(part["passed"], part["names"])
            self.assertEqual(part["exit_code"], 0)
        self.assertEqual(len(calls), 4)

    def test_unwritable_receipt_never_claims_or_runs_success(self):
        self.receipt.mkdir()
        result, calls = self.invoke("pipeline")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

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
        pipeline = self.root / "internal/pipeline"
        (pipeline / "fixture.txt").write_text("native package working directory")
        (pipeline / "coverage_test.go").write_text(textwrap.dedent('''
            package pipeline
            import ("fmt"; "os"; "path/filepath"; "testing")
            func mark(name string) {
                value, err := os.ReadFile("fixture.txt")
                if err != nil || string(value) != "native package working directory" { panic("wrong package cwd") }
                f, err := os.OpenFile(filepath.Join(os.Getenv("CI_RACE_MARKERS"), name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
                if err != nil { panic(err) }; if err := f.Close(); err != nil { panic(err) }
            }
            func TestAlpha(t *testing.T) {
                mark("pipeline")
                t.Run("nested-one", func(t *testing.T) { mark("nested-one") })
                t.Run("nested-two", func(t *testing.T) { mark("nested-two") })
            }
            func TestZulu(t *testing.T) { mark("zulu") }
            func TestSkip(t *testing.T) { mark("skipped"); t.Skip("native Go skip remains successful") }
            func FuzzBeta(f *testing.F) {
                f.Add("seed-one"); f.Add("seed-two")
                f.Fuzz(func(t *testing.T, input string) { mark(input) })
            }
            func Example() {
                mark("example"); fmt.Println("example")
                // Output: example
            }
        '''))
        # Use the real Go tool, not the command-boundary stub, with no external modules.
        env = dict(os.environ, GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local", CI_RACE_MARKERS=str(markers),
                   CI_RACE_COVERAGE_RECEIPT=str(self.receipt))
        for group in ("pipeline", "other"):
            result = subprocess.run([sys.executable, str(HELPER), group], cwd=self.root,
                                    env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(p.name for p in markers.iterdir()),
                         ["example", "nested-one", "nested-two", "other", "pipeline", "seed-one", "seed-two", "skipped", "zulu"])
        self.assertTrue(self.receipt.is_file(), "native Go execution did not produce its coverage receipt")
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual(receipt["discovered"], ["Example", "FuzzBeta", "TestAlpha", "TestSkip", "TestZulu"])
        self.assertEqual(receipt["status"], "passed")
        self.assertEqual([name for part in receipt["partitions"] for name in part["skipped"]], ["TestSkip"])
        self.assertNotIn("TestSkip", [name for part in receipt["partitions"] for name in part["passed"]])
        if evidence := os.environ.get("CI_RACE_REGRESSION_ARTIFACT_DIR"):
            target = Path(evidence)
            target.mkdir(parents=True, exist_ok=True)
            (target / "real-module-coverage.json").write_text(json.dumps(receipt, indent=2) + "\n")
            (target / "real-module-markers.json").write_text(json.dumps(sorted(p.name for p in markers.iterdir())) + "\n")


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
