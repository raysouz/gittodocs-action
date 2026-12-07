"""Security and integrity of the Action wrapper beyond the contract scenarios (DIST-04-B/C/D/G)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest import mock

import releasekit as rk
from support import OPENSSL, ScriptedTransport, test_environment

from gittodocs_action import cli, config, signature
from gittodocs_action.wrapper import Request, Wrapper

V = "0.21.0"


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 not available")
class WrapperSecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = rk.TestSigner("gtd-release-0000-90")
        cls.rogue = rk.TestSigner("gtd-release-0000-90")  # same id, other key
        cls.pkgs = {p: rk.package(V, p) for p in ("linux-amd64", "linux-arm64")}
        cls.man = rk.manifest(V, cls.pkgs, cls.signer.key_id)
        cls.sig = cls.signer.sign(cls.man)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.signer, cls.rogue):
            shutil.rmtree(s.dir, ignore_errors=True)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def env(self, name="dev", trust=None, **kw):
        return test_environment(name, {self.signer.key_id: self.signer.public} if trust is None else trust, **kw)

    def run_wrapper(self, auth, downloads, *, platform="linux-arm64", key=rk.KEY, environment="dev", env=None,
                    version=V, install=True, on_missing="fail"):
        t = ScriptedTransport(auth, downloads)
        req = Request(environment=environment, api_key=key, engine_version=version, runner_platform=platform,
                      on_missing_key=on_missing, run_id="7")
        w = Wrapper(req, env or self.env(environment), t, openssl=OPENSSL, now=lambda: rk.NOW,
                    sleep=lambda _s: None, install_dir=self.tmp / "install" if install else None)
        return w.run(), t

    def good(self, platform="linux-arm64", man=None, sig=None, **kw):
        return rk.ok(rk.authorization(man or self.man, sig or self.sig, self.signer.key_id, V, platform, **kw))

    # --- happy path, both architectures, idempotent ------------------------------------------
    def test_verified_install_on_both_architectures(self):
        for platform in ("linux-amd64", "linux-arm64"):
            with self.subTest(platform):
                out, t = self.run_wrapper([self.good(platform)], [{"status": 200, "content": self.pkgs[platform]}],
                                          platform=platform)
                self.assertEqual((out.decision, out.exit_code), ("run", 0), out.log)
                path = Path(out.engine_path)
                self.assertEqual(path, self.tmp / "install" / V / platform / "gittodocs")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                self.assertEqual(out.artifact_sha256, hashlib.sha256(self.pkgs[platform]).hexdigest())
                self.assertEqual(len(t.calls), 1)

    def test_rerun_is_idempotent(self):
        first, _ = self.run_wrapper([self.good()], [{"status": 200, "content": self.pkgs["linux-arm64"]}])
        before = Path(first.engine_path).read_bytes()
        second, _ = self.run_wrapper([self.good()], [{"status": 200, "content": self.pkgs["linux-arm64"]}])
        self.assertEqual((second.decision, second.engine_path), ("run", first.engine_path))
        self.assertEqual(Path(second.engine_path).read_bytes(), before)
        self.assertEqual(sorted(p.name for p in Path(first.engine_path).parent.iterdir()), ["gittodocs"])

    # --- integrity ------------------------------------------------------------------------------
    def test_tampered_package_is_never_installed(self):
        bad = bytearray(self.pkgs["linux-arm64"])
        bad[-10] ^= 0xFF
        out, _ = self.run_wrapper([self.good()], [{"status": 200, "content": bytes(bad)}])
        self.assertEqual((out.exit_code, out.error), (24, "digest_mismatch"))
        self.assertFalse((self.tmp / "install").exists())

    def test_tampered_manifest_and_signatures(self):
        edited = self.man.replace(b'"0.1.0"', b'"0.0.9"')
        cases = {
            "manifest edited after signing": self.good(man=edited, sig=self.sig),
            "signature by another key with the pinned id": self.good(sig=self.rogue.sign(self.man)),
            "signature bit flip": self.good(sig=bytes([self.sig[0] ^ 1]) + self.sig[1:]),
        }
        for name, resp in cases.items():
            with self.subTest(name):
                out, _ = self.run_wrapper([resp], [{"status": 200, "content": self.pkgs["linux-arm64"]}])
                self.assertEqual((out.exit_code, out.error), (24, "invalid_signature"), out.log)
                self.assertEqual(out.downloads, 0)

    def test_unauthorized_and_test_keys_are_rejected(self):
        for name, trust in {"empty operational store": {},
                            "other key id only": {"gtd-release-0000-11": self.signer.public}}.items():
            with self.subTest(name):
                out, _ = self.run_wrapper([self.good()], [], env=self.env(trust=trust))
                self.assertEqual((out.exit_code, out.error), (24, "unknown_signing_key"))

    def test_both_verifiers_must_accept(self):
        for which in ("ed25519", "openssl"):
            with self.subTest(rejecting=which):
                target = ("gittodocs_action.ed25519.verify" if which == "ed25519"
                          else "gittodocs_action.signature.openssl_verify")
                with mock.patch(target, return_value=False):
                    out, _ = self.run_wrapper([self.good()], [{"status": 200, "content": self.pkgs["linux-arm64"]}])
                self.assertEqual((out.exit_code, out.error), (24, "invalid_signature"))

    def test_missing_openssl_fails_closed(self):
        with mock.patch.object(signature, "find_openssl", side_effect=signature.VerifierUnavailable("no openssl")):
            out, _ = self.run_wrapper([self.good()], [])
        self.assertEqual((out.exit_code, out.error), (26, "verifier_unavailable"))
        with self.assertRaises(signature.VerifierUnavailable):
            signature.find_openssl("/bin/echo")

    def test_architecture_and_binary_checks(self):
        amd_in_arm = rk.package(V, "linux-arm64", binary=rk.fake_elf("linux-amd64"))
        cases = {
            "x86_64 binary in the arm64 package": (amd_in_arm, (26, "binary_platform_mismatch")),
            "not an ELF": (rk.package(V, "linux-arm64", binary=b"#!/bin/sh\necho pwned\n" + b"\0" * 64),
                           (26, "binary_platform_mismatch")),
            "BUILDINFO of another version": (rk.package(V, "linux-arm64", buildinfo={"version": "0.20.0"}), (24, "manifest_mismatch")),
            "BUILDINFO of another platform": (rk.package(V, "linux-arm64", buildinfo={"platform": "linux-amd64"}),
                                              (24, "manifest_mismatch")),
            "BUILDINFO binary digest differs": (rk.package(V, "linux-arm64", buildinfo={"binary_sha256": "0" * 64}),
                                                (24, "manifest_mismatch")),
            "missing BUILDINFO": (rk.tarball({"gittodocs": rk.fake_elf("linux-arm64")}), (24, "unexpected_archive_content")),
            "extra file": (rk.tarball({"gittodocs": rk.fake_elf("linux-arm64"), "BUILDINFO.json": b"{}",
                                       "evil.sh": b"x"}), (24, "unexpected_archive_content")),
            "path traversal": (rk.tarball({"../gittodocs": rk.fake_elf("linux-arm64")}), (24, "unexpected_archive_content")),
            "symlink entrypoint": (rk.tarball({"BUILDINFO.json": b"{}"}, links={"gittodocs": "/bin/sh"}),
                                   (24, "unexpected_archive_content")),
            "not a tarball": (b"\x1f\x8b garbage", (24, "unexpected_archive_content")),
        }
        for name, (pkg, expected) in cases.items():
            with self.subTest(name):
                man = rk.manifest(V, {"linux-arm64": pkg}, self.signer.key_id)
                out, _ = self.run_wrapper([self.good(man=man, sig=self.signer.sign(man))],
                                          [{"status": 200, "content": pkg}])
                self.assertEqual((out.exit_code, out.error), expected, out.log)
                self.assertEqual(out.engine_path, "")
                self.assertFalse((self.tmp / "install" / V / "linux-arm64" / "gittodocs").exists())

    def test_release_without_the_runner_platform(self):
        man = rk.manifest(V, {"linux-amd64": self.pkgs["linux-amd64"]}, self.signer.key_id)
        out, _ = self.run_wrapper([self.good(man=man, sig=self.signer.sign(man))], [])
        self.assertEqual((out.exit_code, out.error), (24, "artifact_not_in_manifest"))

    def test_untrusted_download_urls(self):
        for host in ("evil.example", "artifacts.example.invalid.evil.example", "user@artifacts.example.invalid"):
            with self.subTest(host=host):
                out, t = self.run_wrapper([self.good(host=host)], [{"status": 200, "content": b"x"}])
                self.assertIn(out.exit_code, (24, 26))
                self.assertEqual(t.download_urls, [])

    # --- authentication, rights and environments --------------------------------------------------
    def test_invalid_expired_revoked_keys_and_missing_rights(self):
        cases = {"invalid/expired/revoked key": (rk.problem(401, "unauthenticated"), 21),
                 "license inactive": (rk.problem(403, "license_inactive"), 22),
                 "M1 product not entitled": (rk.problem(403, "product_not_entitled"), 22),
                 "release not found": (rk.problem(404, "release_not_found"), 23),
                 "release revoked": (rk.problem(410, "release_revoked"), 23)}
        for name, (resp, code) in cases.items():
            with self.subTest(name):
                out, t = self.run_wrapper([resp], [])
                self.assertEqual(out.exit_code, code)
                self.assertEqual(len(t.calls), 1)
        out, _ = self.run_wrapper([self.good(rights=("download",))], [])
        self.assertEqual((out.exit_code, out.error), (22, "execute_not_granted"))

    def test_dev_and_prod_are_isolated_before_any_request(self):
        cases = {"DEV key on prod": ("prod", rk.KEY), "LIVE key on dev": ("dev", rk.LIVE_KEY),
                 "TEST key on prod": ("prod", "gtd_test_abcdefghij234567_" + "T" * 43),
                 "TEST key on dev": ("dev", "gtd_test_abcdefghij234567_" + "T" * 43)}
        for name, (environment, key) in cases.items():
            with self.subTest(name):
                out, t = self.run_wrapper([self.good()], [], environment=environment, key=key)
                self.assertEqual((out.exit_code, out.error, len(t.calls)), (21, "unauthenticated", 0))

    def test_invalid_environment_is_refused_first(self):
        for bad in ("staging", "PROD", "", "dev ", "production"):
            with self.subTest(bad=bad):
                out, t = self.run_wrapper([self.good()], [], environment=bad, env=self.env("dev"))
                self.assertEqual((out.exit_code, out.error, len(t.calls)), (26, "invalid_environment", 0))

    def test_unpublished_endpoint_fails_closed(self):
        out, t = self.run_wrapper([self.good()], [], env=self.env(endpoint=None))
        self.assertEqual((out.exit_code, out.error, len(t.calls)), (25, "distribution_not_configured", 0))

    def test_timeouts_network_and_5xx(self):
        out, t = self.run_wrapper([{"status": 0}] * 3, [])
        self.assertEqual((out.exit_code, out.error, len(t.calls)), (25, "network_error", 3))
        out, t = self.run_wrapper([rk.problem(503, "service_unavailable", **{"Retry-After": "600"})] * 3, [])
        self.assertEqual((out.exit_code, len(t.calls)), (25, 3))
        out, _ = self.run_wrapper([self.good()], [{"status": 0}, {"status": 0}])
        self.assertEqual((out.exit_code, out.error, out.downloads), (25, "artifact_download_failed", 2))

    def test_retry_after_is_capped(self):
        waits = []
        t = ScriptedTransport([rk.problem(429, "rate_limited", **{"Retry-After": "3600"}), self.good()],
                              [{"status": 200, "content": self.pkgs["linux-arm64"]}])
        w = Wrapper(Request("dev", rk.KEY, V, "linux-arm64", "fail"), self.env(), t, openssl=OPENSSL,
                    now=lambda: rk.NOW, sleep=waits.append)
        self.assertEqual(w.run().decision, "run")
        self.assertEqual(waits, [30])

    def test_redirect_and_unexpected_status(self):
        out, _ = self.run_wrapper([{"status": 302, "headers": {"Location": "https://evil.example/"}, "body": None}], [])
        self.assertEqual(out.exit_code, 26)

    def test_wrapper_too_old_for_release(self):
        man = rk.manifest(V, self.pkgs, self.signer.key_id, min_wrapper="9.0.0")
        out, _ = self.run_wrapper([self.good(man=man, sig=self.signer.sign(man))], [])
        self.assertEqual((out.exit_code, out.error), (26, "wrapper_unsupported"))

    # --- secrets --------------------------------------------------------------------------------
    def test_secret_never_logged(self):
        secret = rk.KEY.split("_")[3]
        responses = [rk.problem(401, "unauthenticated")]
        responses[0]["body"]["detail"] = f"bad key {rk.KEY} {secret}"
        out, _ = self.run_wrapper(responses, [])
        joined = "\n".join(out.log)
        self.assertNotIn(rk.KEY, joined)
        self.assertNotIn(secret, joined)
        out, _ = self.run_wrapper([self.good()], [{"status": 200, "content": self.pkgs["linux-arm64"]}])
        self.assertNotIn("X-Amz-Signature", "\n".join(out.log))
        self.assertNotIn("https://", "\n".join(out.log))

    def test_log_sanitizer_redacts_key_secret_and_urls(self):
        # Direct check of the sanitizer every log line goes through (defense in depth).
        req = Request(environment="dev", api_key=rk.KEY, engine_version=V, runner_platform="linux-arm64",
                      on_missing_key="fail")
        w = Wrapper(req, self.env(), ScriptedTransport([], []), openssl=OPENSSL)
        secret = rk.KEY.split("_")[3]
        w.log(f"key={rk.KEY} secret={secret} url=https://artifacts.example.invalid/a?X-Amz-Signature=abc")
        line = w.out.log[-1]
        for leaked in (rk.KEY, secret, "X-Amz-Signature", "https://"):
            self.assertNotIn(leaked, line)
        self.assertIn("***", line)
        self.assertIn("<url redacted>", line)

    def test_server_text_with_urls_is_redacted(self):
        body = rk.authorization(self.man, self.sig, self.signer.key_id, V, "linux-arm64")
        body["notices"] = [{"code": "release_deprecated",
                            "message": "see https://artifacts.example.invalid/x?X-Amz-Signature=abc for details"}]
        out, _ = self.run_wrapper([rk.ok(body)], [{"status": 200, "content": self.pkgs["linux-arm64"]}])
        self.assertEqual(out.decision, "run")
        joined = "\n".join(out.log)
        self.assertIn("notice release_deprecated", joined)
        self.assertNotIn("X-Amz-Signature", joined)
        self.assertIn("<url redacted>", joined)

    def test_echoed_key_in_authorization_is_refused(self):
        body = rk.authorization(self.man, self.sig, self.signer.key_id, V, "linux-arm64")
        body["notices"] = [{"code": "key_expiring", "message": f"key {rk.KEY}"[:256]}]
        out, _ = self.run_wrapper([rk.ok(body)], [])
        self.assertEqual((out.exit_code, out.error), (26, "malformed_response"))


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 not available")
class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.output = self.tmp / "gh-output"

    def fetch(self, **env):
        base = {"GITHUB_OUTPUT": str(self.output), "RUNNER_TEMP": str(self.tmp), "RUNNER_OS": "Linux",
                "RUNNER_ARCH": "ARM64", "GITHUB_EVENT_NAME": "push", "GITHUB_ACTIONS": "true", **env}
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.object(cli, "runner_platform", return_value="linux-arm64"):
            code = cli.fetch(base, transport=ScriptedTransport([], []), openssl=OPENSSL)
        return code, buf.getvalue(), dict(line.split("=", 1) for line in self.output.read_text().splitlines()
                                          if self.output.exists())

    def test_default_environment_is_prod_and_closed(self):
        code, log, outs = self.fetch(INPUT_API_KEY=rk.LIVE_KEY)
        self.assertEqual((code, outs["environment"], outs["skipped"]), (25, "prod", "false"))
        self.assertIn("distribution_not_configured", log)

    def test_dev_key_without_explicit_dev_never_reaches_dev(self):
        code, log, outs = self.fetch(INPUT_API_KEY=rk.KEY)
        self.assertEqual((code, outs["environment"]), (21, "prod"))

    def test_invalid_environment(self):
        code, log, outs = self.fetch(INPUT_API_KEY=rk.KEY, INPUT_ENVIRONMENT="staging")
        self.assertEqual(code, 26)
        self.assertIn("environment must be dev or prod", log)

    def test_key_is_masked_first_and_never_printed_again(self):
        code, log, _ = self.fetch(INPUT_API_KEY=rk.KEY, INPUT_ENVIRONMENT="dev")
        lines = log.splitlines()
        self.assertEqual(lines[0], f"::add-mask::{rk.KEY}")
        self.assertNotIn(rk.KEY, "\n".join(lines[1:]))

    def test_missing_key_skip_on_pull_request_and_fail_on_push(self):
        code, _, outs = self.fetch(GITHUB_EVENT_NAME="pull_request")
        self.assertEqual((code, outs["skipped"]), (0, "true"))
        code, _, outs = self.fetch()
        self.assertEqual((code, outs["skipped"]), (20, "false"))
        code, _, _ = self.fetch(GITHUB_EVENT_NAME="pull_request", INPUT_ON_MISSING_KEY="fail")
        self.assertEqual(code, 20)

    def test_runner_platform_detection(self):
        with mock.patch("platform.system", return_value="Linux"), mock.patch("platform.machine", return_value="aarch64"):
            self.assertEqual(cli.runner_platform({"RUNNER_OS": "Linux", "RUNNER_ARCH": "ARM64"}), "linux-arm64")
            self.assertEqual(cli.runner_platform({"RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"}), "unsupported")
        with mock.patch("platform.system", return_value="Darwin"), mock.patch("platform.machine", return_value="arm64"):
            self.assertEqual(cli.runner_platform({"RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64"}), "unsupported")
        with mock.patch("platform.system", return_value="Linux"), mock.patch("platform.machine", return_value="x86_64"):
            self.assertEqual(cli.runner_platform({"RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"}), "linux-amd64")

    def test_guard_deletes_outputs_with_the_key(self):
        out = self.tmp / "out"
        (out / "reports").mkdir(parents=True)
        (out / "report.json").write_text("{}")
        self.assertEqual(cli.guard({"INPUT_API_KEY": rk.KEY, "GITTODOCS_OUTPUT_DIRECTORY": str(out)}), 0)
        (out / "reports" / "leak.err").write_text("secret " + rk.KEY.split("_")[3])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.guard({"INPUT_API_KEY": rk.KEY, "GITTODOCS_OUTPUT_DIRECTORY": str(out)}), 24)
        self.assertEqual(list(out.iterdir()), [])


class ConfigTest(unittest.TestCase):
    def test_endpoint_must_be_https_origin(self):
        for bad in ("http://x.example", "https://x.example/path", "https://user@x.example", "ftp://x"):
            with self.subTest(bad), self.assertRaises(config.ConfigError):
                config._endpoint(bad)
        self.assertEqual(config._endpoint("https://api.example.com"), "https://api.example.com")

    def test_trust_store_environment_binding(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = tmp / "t.json"
        p.write_text(json.dumps({"environment": "dev", "keys": {}}))
        with self.assertRaises(config.ConfigError):
            config.load_trust_store(p, "prod")
        p.write_text(json.dumps({"environment": "dev", "keys": {"bad-id": "AAAA"}}))
        with self.assertRaises((config.ConfigError, ValueError)):
            config.load_trust_store(p, "dev")


if __name__ == "__main__":
    unittest.main()
