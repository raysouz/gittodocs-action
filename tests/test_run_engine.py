"""run-engine.sh with an instrumented fake engine: offline environment, untouched repository, reports."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from support import ROOT

SCRIPT = ROOT / "scripts" / "run-engine.sh"
FAKE = r"""#!/usr/bin/env bash
# Fake engine for tests: records its environment and arguments, writes plausible outputs.
env | sort >>"$FAKE_ENGINE_LOG.env"
echo "$*" >>"$FAKE_ENGINE_LOG.args"
cmd=$1; shift
out=""
while [ $# -gt 0 ]; do [ "$1" = -out ] && out=$2; shift; done
case "$cmd" in
  version) echo "gittodocs 0.21.0 (fake)" ;;
  diff) echo '{"has_architectural_changes": true, "summary": {"nodes_added": 1, "nodes_modified": 0, "nodes_removed": 0}}' ;;
  docs) mkdir -p "$out"; echo '# Architecture' >"$out/README.md"
        echo '{"source": {"kind": "commit"}, "documentation": {"views": ["context"], "components": 2, "relations": 1, "topology_checksum": "abc"}}' ;;
  validate) echo '{"valid": '"${FAKE_VALID:-true}"', "summary": {"errors": 0, "warnings": 0}}' ;;
esac
exit "${FAKE_EXIT:-0}"
"""


@unittest.skipIf(shutil.which("jq") is None or shutil.which("git") is None, "git and jq required")
class RunEngineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        git = lambda *a: subprocess.run(["git", "-C", str(self.ws), *a], check=True, capture_output=True)  # noqa: E731
        git("init", "-q")
        git("config", "user.email", "t@example.invalid")
        git("config", "user.name", "t")
        (self.ws / ".gittodocs.yaml").write_text("version: 1\nrepository_id: sample\n")
        git("add", ".")
        git("commit", "-qm", "one")
        (self.ws / "compose.yaml").write_text("services: {}\n")
        git("add", ".")
        git("commit", "-qm", "two")
        self.engine = self.tmp / "engine"
        self.engine.write_text(FAKE)
        self.engine.chmod(0o700)
        self.log = self.tmp / "engine-log"

    def run_script(self, **env):
        base = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "GITHUB_WORKSPACE": str(self.ws),
                "RUNNER_TEMP": str(self.tmp / "runner"), "GITTODOCS_BIN": str(self.engine),
                "FAKE_ENGINE_LOG": str(self.log), "GITHUB_OUTPUT": str(self.tmp / "out.txt"),
                "GITHUB_EVENT_NAME": "push", "GITTODOCS_ENVIRONMENT": "dev", "GITTODOCS_ENGINE_VERSION": "0.21.0",
                "GITTODOCS_RELEASE_ID": "rel_X", "GITTODOCS_API_KEY": "gtd_dev_leak", "INPUT_API_KEY": "gtd_dev_leak",
                "GITTODOCS_STATE_API_TOKEN": "state-token", "GITTODOCS_STATE_API_URL": "https://state.invalid", **env}
        return subprocess.run(["bash", str(SCRIPT)], env=base, capture_output=True, text=True)

    def test_offline_run_reports_and_untouched_repository(self):
        head = subprocess.run(["git", "-C", str(self.ws), "rev-parse", "HEAD"], capture_output=True, text=True).stdout
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        outs = dict(l.split("=", 1) for l in (self.tmp / "out.txt").read_text().splitlines())
        out = Path(outs["output-directory"])
        self.assertFalse(str(out).startswith(str(self.ws)))
        report = json.loads((out / "report.json").read_text())
        self.assertEqual((report["mode"], report["offline_only"], report["sent_to_saas"], report["state_updated"]),
                         ("offline", True, False, False))
        self.assertEqual((report["environment"], report["engine"]["version"]), ("dev", "0.21.0"))
        self.assertTrue(report["repository_untouched"])
        self.assertEqual(outs["valid"], "true")
        self.assertTrue((out / "docs" / "README.md").is_file())
        self.assertEqual(subprocess.run(["git", "-C", str(self.ws), "rev-parse", "HEAD"], capture_output=True,
                                        text=True).stdout, head)
        self.assertEqual(subprocess.run(["git", "-C", str(self.ws), "status", "--porcelain"], capture_output=True,
                                        text=True).stdout, "")
        # The engine environment: offline-only, no key and no State API settings.
        env = (self.log.parent / "engine-log.env").read_text()
        self.assertIn("GITTODOCS_OFFLINE_ONLY=true", env)
        for leaked in ("gtd_dev_leak", "state-token", "state.invalid", "GITTODOCS_API_KEY", "INPUT_API_KEY"):
            self.assertNotIn(leaked, env)
        self.assertNotIn("gtd_dev_leak", "".join(p.read_text() for p in out.rglob("*") if p.is_file()))

    def test_invalid_result_fails_when_requested(self):
        r = self.run_script(FAKE_VALID="false")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("invalid result", r.stdout)
        shutil.rmtree(self.tmp / "runner")
        self.assertEqual(self.run_script(FAKE_VALID="false", INPUT_FAIL_ON_INVALID="false").returncode, 0)

    def test_output_inside_repository_is_refused(self):
        r = self.run_script(INPUT_OUTPUT_DIRECTORY=str(self.ws / "docs"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("outside the repository", r.stdout)
        self.assertFalse((self.ws / "docs").exists())

    def test_missing_engine_or_config(self):
        self.assertNotEqual(self.run_script(GITTODOCS_BIN=str(self.tmp / "absent")).returncode, 0)
        (self.ws / ".gittodocs.yaml").unlink()
        r = self.run_script()
        self.assertIn(".gittodocs.yaml not found", r.stdout)


class ActionDefinitionTest(unittest.TestCase):
    """Static invariants of action.yml (no interpolation into scripts, pinned upload, no bypass)."""

    @classmethod
    def setUpClass(cls):
        import re
        cls.text = (ROOT / "action.yml").read_text()
        cls.re = re

    def test_inputs_reach_scripts_only_through_env(self):
        for block in self.re.findall(r"run: (.+)", self.text):
            self.assertNotIn("${{", block)

    def test_defaults_and_contract(self):
        self.assertRegex(self.text, r"environment:\n\s+description: .*\n\s+required: false\n\s+default: prod")
        self.assertNotIn("distribution-api-url", self.text)
        self.assertNotIn("cli-path", self.text)
        self.assertNotIn("continue-on-error", self.text)
        self.assertNotIn("state-api", self.text)

    def test_third_party_actions_pinned_by_sha(self):
        for uses in self.re.findall(r"uses: (\S+)", self.text):
            self.assertRegex(uses, r"@[0-9a-f]{40}$")

    def test_upload_only_after_guard(self):
        self.assertIn("steps.guard.outcome == 'success'", self.text)
        self.assertLess(self.text.index("id: guard"), self.text.index("actions/upload-artifact@"))

    def test_api_key_only_in_fetch_and_guard(self):
        self.assertEqual(self.text.count("inputs.api-key"), 2)
        analyze = self.text[self.text.index("id: analyze"):self.text.index("id: guard")]
        self.assertNotIn("api-key", analyze)


if __name__ == "__main__":
    unittest.main()
