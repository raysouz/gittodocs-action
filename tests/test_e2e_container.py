"""End-to-end (TEST only): real M1 engine, TLS stub API, Linux containers without network.

Requires Docker, the runner-like image and a signed TEST release directory (manifest.json,
manifest.json.sig, rogue.sig, test-trust-store.json and both engine packages) in
GITTODOCS_E2E_RELEASE_DIR. Skipped otherwise. Not a DEV homologation: no real endpoint, no real key.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from support import ROOT

IMAGE = os.environ.get("GITTODOCS_E2E_IMAGE", "catthehacker/ubuntu:act-24.04")
RELEASE = os.environ.get("GITTODOCS_E2E_RELEASE_DIR", "")
EXPECTED = {"valid": 0, "valid-rerun": 0, "latest": 0, "revoked": 21, "tampered-package": 24, "rogue-signature": 24,
            "rate-limited": 25, "redirect": 26, "execute-missing": 22, "api-down": 25, "unknown-release": 23,
            "dev-key-on-prod": 21, "default-prod": 21, "invalid-environment": 26}
ELF = {"linux-arm64": "ARM aarch64", "linux-amd64": "x86-64"}


@unittest.skipUnless(RELEASE and shutil.which("docker"), "set GITTODOCS_E2E_RELEASE_DIR and install Docker")
class ContainerE2ETest(unittest.TestCase):
    def run_platform(self, platform):
        results = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, results, True)
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", platform.replace("-", "/"),
                            "-v", f"{ROOT}:/action:ro", "-v", f"{RELEASE}:/release:ro", "-v", f"{results}:/results",
                            IMAGE, "bash", "/action/tests/e2e/in_container.sh"],
                           capture_output=True, text=True, timeout=1200)
        path = results / f"{platform}.json"
        self.assertTrue(path.is_file(), r.stdout[-2000:] + r.stderr[-2000:])
        return json.loads(path.read_text())

    def check(self, d, platform):
        self.assertEqual(d["platform"], platform)
        self.assertNotIn("eth0", d["network_interfaces"], "container must have no network")
        self.assertEqual({c["case"]: c["exit"] for c in d["cases"]}, EXPECTED)
        for c in d["cases"]:
            lines = c["log"].splitlines()
            # The runner hides ::add-mask:: commands; it must come first, and no other line may hold the key.
            self.assertTrue(lines[0].startswith("::add-mask::gtd_dev_"), c["case"])
            self.assertNotIn("E2eTestSecretNeverAReal", "\n".join(lines[1:]), c["case"])
            self.assertNotIn("X-Amz-Signature", c["log"])
            if c["exit"] != 0:
                self.assertEqual(c["outputs"].get("engine-path", ""), "")
        by = {c["case"]: c for c in d["cases"]}
        # Re-execution in the same runner temp directory reinstalls the same verified engine in place.
        self.assertEqual(by["valid"]["outputs"]["engine-path"], by["valid-rerun"]["outputs"]["engine-path"])
        self.assertEqual(by["valid"]["outputs"]["release-id"], by["valid-rerun"]["outputs"]["release-id"])
        self.assertEqual(by["default-prod"]["outputs"]["environment"], "prod")
        run = d["run"]
        self.assertEqual(run["exit"], 0, run["log"][-3000:])
        self.assertIn(ELF[platform], d["engine"]["file"])
        self.assertIn("statically linked", d["engine"]["file"])
        report = run["report"]
        self.assertEqual((report["mode"], report["offline_only"], report["sent_to_saas"]), ("offline", True, False))
        self.assertTrue(report["validation"]["valid"])
        self.assertEqual(report["engine"]["version"], "0.21.0")
        self.assertTrue(report["diff"]["has_architectural_changes"])
        self.assertIn("docs/README.md", run["files"])
        self.assertFalse(run["key_in_outputs"])
        self.assertFalse(run["state_token_in_outputs"])
        self.assertEqual(d["guard_exit"], 0)
        self.assertTrue(d["repository_untouched"])

    def test_linux_arm64(self):
        self.check(self.run_platform("linux-arm64"), "linux-arm64")

    @unittest.skipIf(os.environ.get("GITTODOCS_E2E_SKIP_AMD64") == "1", "amd64 emulation disabled")
    def test_linux_amd64(self):
        self.check(self.run_platform("linux-amd64"), "linux-amd64")


if __name__ == "__main__":
    unittest.main()
