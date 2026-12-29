#!/usr/bin/env python3
"""Guard the release workflow's bounded provenance-attestation retries."""
from pathlib import Path
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest

WORKFLOW = Path(__file__).parents[1] / "workflows" / "release.yml"


def step_block(workflow: str, name: str) -> str:
    match = re.search(
        rf"(?ms)^      - name: {re.escape(name)}\n(.*?)(?=^      - |\Z)",
        workflow,
    )
    return match.group(1) if match else ""


class ReleaseAttestationRetryTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW.read_text()

    def test_release_file_attestation_is_retried_once_after_failure(self):
        first = step_block(self.workflow, "Attest release files")
        delay = step_block(self.workflow, "Wait before retrying release-file attestation")
        retry = step_block(self.workflow, "Retry release-file attestation once")
        require = step_block(self.workflow, "Require release-file attestation")

        self.assertIn("id: release_files_attest_first", first)
        self.assertIn("continue-on-error: true", first)
        self.assertIn("actions/attest-build-provenance@", first)
        self.assertIn("if: steps.release_files_attest_first.outcome == 'failure'", delay)
        self.assertIn("sleep 15", delay)
        self.assertIn("if: steps.release_files_attest_first.outcome == 'failure'", retry)
        self.assertIn("continue-on-error: true", retry)
        self.assertIn("actions/attest-build-provenance@", retry)
        self.assertIn("subject-path:", retry)
        paths = re.compile(r"(?m)^          subject-path: \|\n((?:^            .+\n)+)")
        self.assertEqual(paths.findall(first), paths.findall(retry))
        self.assertIn("if: steps.release_files_attest_first.outcome != 'success' && steps.release_files_attest_retry.outcome != 'success'", require)
        self.assertIn("exit 1", require)

    def test_release_file_retry_precedes_container_attestation_and_release_creation(self):
        retry_at = self.workflow.index("Retry release-file attestation once")
        require_at = self.workflow.index("Require release-file attestation")
        container_at = self.workflow.index("Attest container provenance (attempt 1)")
        release_at = self.workflow.index("Create release")
        self.assertLess(retry_at, require_at)
        self.assertLess(require_at, container_at)
        self.assertLess(container_at, release_at)


class ReleaseReaderContractTests(unittest.TestCase):
    CAPABILITIES = b'{"schema_version":1,"reader_protocols":["manual-editorial-publication-v1"]}\n'
    IMAGE_ID = "sha256:" + "b" * 64

    def setUp(self):
        self.workflow = WORKFLOW.read_text()
        self.temp = tempfile.TemporaryDirectory(prefix="threat-bot-reader-release-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "dist").mkdir()
        self.env = {
            "PATH": os.environ["PATH"],
            "REPOSITORY": "CraftedSignal/threat-bot",
            "VERSION": "v0.1.46",
            "REVISION": "a" * 40,
            "IMAGE": "ghcr.io/craftedsignal/threat-bot",
            "DIGEST": "sha256:" + "c" * 64,
        }

    def run_body(self, name):
        block = step_block(self.workflow, name)
        self.assertIn("        run: |\n", block, name)
        return textwrap.dedent(block.split("        run: |\n", 1)[1])

    def python_body(self, name):
        match = re.search(r"(?ms)^python3 - <<'PY'\n(.*?)^PY(?:\n|$)", self.run_body(name))
        self.assertIsNotNone(match, name)
        return match.group(1)

    def record(self, payload=CAPABILITIES):
        if payload is not None:
            (self.root / "dist/reader-capabilities.json").write_bytes(payload)
        return subprocess.run(
            [sys.executable, "-c", self.python_body("Record published image identity")],
            cwd=self.root, env=self.env, capture_output=True, text=True,
        )

    def test_exact_native_declaration_produces_schema_two_and_preserves_identity(self):
        result = self.record()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((self.root / "dist/release-record.json").read_text()), {
            "schema_version": 2,
            "repository": "CraftedSignal/threat-bot",
            "version": "v0.1.46",
            "revision": "a" * 40,
            "image": "ghcr.io/craftedsignal/threat-bot@sha256:" + "c" * 64,
            "image_digest": "sha256:" + "c" * 64,
            "platform": "linux/amd64",
            "workflow": ".github/workflows/release.yml",
            "reader_protocols": ["manual-editorial-publication-v1"],
        })

    def test_missing_native_declaration_cannot_create_a_reader_record(self):
        result = self.record(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/release-record.json").exists())

    def test_noncanonical_or_unsupported_native_bytes_cannot_create_a_reader_record(self):
        invalid = [
            b"", b"x" * 1025, b"help\n", b"\xff", self.CAPABILITIES + b"{}\n",
            self.CAPABILITIES + b"log\n", self.CAPABILITIES.rstrip(b"\n"),
            b'{"schema_version":true,"reader_protocols":["manual-editorial-publication-v1"]}\n',
            b'{"schema_version":2,"reader_protocols":["manual-editorial-publication-v1"]}\n',
            b'{"schema_version":1,"schema_version":1,"reader_protocols":["manual-editorial-publication-v1"]}\n',
            b'{"schema_version":1,"reader_protocols":[]}\n',
            b'{"schema_version":1,"reader_protocols":["unknown"]}\n',
            b'{"schema_version":1,"reader_protocols":["manual-editorial-publication-v1","manual-editorial-publication-v1"]}\n',
            b'{"schema_version":1,"reader_protocols":["manual-editorial-publication-v1"],"supports":true}\n',
        ]
        for payload in invalid:
            with self.subTest(payload=payload[:100]):
                result = self.record(payload)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "dist/release-record.json").exists())

    def test_invalid_published_digest_still_refuses(self):
        self.env["DIGEST"] = "latest"
        result = self.record()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/release-record.json").exists())

    def capture(self, payload=CAPABILITIES, exit_code=0, ignore_term=False, ignore_cleanup_term=False):
        binary = self.root / "bin"
        binary.mkdir(exist_ok=True)
        docker = binary / "docker"
        docker.write_text("#!" + sys.executable + "\n" + textwrap.dedent('''\
            import json, os, signal, subprocess, sys, time
            from pathlib import Path
            args = sys.argv[1:]
            with open(os.environ["DOCKER_CALLS"], "a") as stream:
                stream.write(json.dumps(args) + "\\n")
            with open(os.environ["STUB_IDENTITIES"], "a") as stream:
                stream.write(json.dumps({"pid": os.getpid(), "pgid": os.getpgid(0)}) + "\\n")
            if args[0] == "run":
                Path(args[args.index("--cidfile") + 1]).write_text("d" * 64)
                if os.environ["IGNORE_TERM"] == "1":
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    child = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)"
                    child_process = subprocess.Popen([sys.executable, "-c", child])
                    with open(os.environ["STUB_IDENTITIES"], "a") as stream:
                        stream.write(json.dumps({"pid": child_process.pid, "pgid": os.getpgid(child_process.pid)}) + "\\n")
                sys.stdout.buffer.write(bytes.fromhex(os.environ["NATIVE_STDOUT_HEX"]))
                sys.stdout.buffer.flush()
                if os.environ["IGNORE_TERM"] == "1":
                    while True:
                        time.sleep(1)
                raise SystemExit(int(os.environ["NATIVE_EXIT_CODE"]))
            if args[:2] == ["rm", "--force"]:
                if os.environ["IGNORE_CLEANUP_TERM"] == "1":
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    while True:
                        time.sleep(1)
                raise SystemExit(0)
            raise SystemExit(93)
        '''))
        docker.chmod(0o755)
        runtime = self.root / "runtime"
        runtime.mkdir(exist_ok=True)
        invocation = getattr(self, "capture_invocation", 0) + 1
        self.capture_invocation = invocation
        calls_path = self.root / f"docker-calls-{invocation}.jsonl"
        identities_path = self.root / f"stub-identities-{invocation}.jsonl"
        env = dict(self.env, PATH=str(binary) + os.pathsep + self.env["PATH"],
                   BUILT_IMAGE_ID=self.IMAGE_ID, RUNNER_TEMP=str(runtime),
                   DOCKER_CALLS=str(calls_path), STUB_IDENTITIES=str(identities_path),
                   NATIVE_STDOUT_HEX=payload.hex(), NATIVE_EXIT_CODE=str(exit_code),
                   IGNORE_TERM=str(int(ignore_term)), IGNORE_CLEANUP_TERM=str(int(ignore_cleanup_term)))
        script = self.run_body("Inspect publication reader capabilities")
        # Accelerate durations only; use the actual timeout executable and process groups.
        if ignore_term or ignore_cleanup_term:
            script = script.replace("30s docker run", "1s docker run")
            script = script.replace("10s docker rm", "1s docker rm")
            script = script.replace("--kill-after=5s", "--kill-after=0.2s")
        process = subprocess.Popen(["bash", "-c", script], cwd=self.root, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                   start_new_session=True)
        exceeded = False
        active = []
        try:
            stdout, stderr = process.communicate(timeout=4)
        except subprocess.TimeoutExpired:
            exceeded = True
        finally:
            identities = [json.loads(line) for line in identities_path.read_text().splitlines()] if identities_path.exists() else []
            if not exceeded:
                for identity in identities:
                    probe = subprocess.run(["ps", "-o", "stat=", "-p", str(identity["pid"])],
                                           capture_output=True, text=True)
                    if probe.returncode == 0 and not probe.stdout.strip().startswith("Z"):
                        active.append(identity["pid"])
            for pgid in {process.pid, *(identity["pgid"] for identity in identities)}:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            stdout, stderr = process.communicate(timeout=2)
        self.assertFalse(exceeded, "capture/cleanup exceeded the finite outer safety deadline")
        self.assertEqual(active, [], "owned Docker-boundary process remained live before harness cleanup")
        result = subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)
        calls = [json.loads(line) for line in calls_path.read_text().splitlines()]
        return result, calls

    def test_build_capture_uses_immutable_image_restrictions_and_cleans_owned_container(self):
        result, calls = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "dist/reader-capabilities.json").read_bytes(), self.CAPABILITIES)
        invocation = calls[0]
        self.assertEqual(invocation[-3:], [self.IMAGE_ID, "publication-reader-floor", "--capabilities"])
        for required in [["--network", "none"], ["--cap-drop", "ALL"],
                         ["--security-opt", "no-new-privileges"]]:
            self.assertTrue(any(invocation[index:index + 2] == required for index in range(len(invocation))))
        self.assertIn("--read-only", invocation)
        self.assertIn("--rm", invocation)
        self.assertEqual(calls[-1], ["rm", "--force", "d" * 64])
        self.assertEqual(list((self.root / "runtime").iterdir()), [])

    def test_failed_or_oversized_capture_refuses_and_cleans_owned_container(self):
        for payload, exit_code in [(self.CAPABILITIES, 7), (b"x" * 2048, 0), (b"help\n", 0)]:
            with self.subTest(payload=payload[:30], exit_code=exit_code):
                result, calls = self.capture(payload, exit_code)
                self.assertNotEqual(result.returncode, 0)
                self.assertLessEqual((self.root / "dist/reader-capabilities.json").stat().st_size, 1025)
                self.assertEqual(calls[-1], ["rm", "--force", "d" * 64])
                self.assertEqual(list((self.root / "runtime").iterdir()), [])

    def test_term_ignoring_capture_and_child_are_killed_before_owned_cid_cleanup(self):
        result, calls = self.capture(ignore_term=True)
        self.assertEqual(result.returncode, 137, result.stderr)
        self.assertEqual(calls[-1], ["rm", "--force", "d" * 64])
        self.assertEqual(list((self.root / "runtime").iterdir()), [])

    def test_term_ignoring_cleanup_is_bounded_and_preserves_capture_failure(self):
        result, calls = self.capture(exit_code=7, ignore_cleanup_term=True)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(calls[-1], ["rm", "--force", "d" * 64])
        self.assertEqual(list((self.root / "runtime").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
