"""Contract scenarios of engine-distribution v0 replayed against the Action wrapper (DIST-04-B/C).

Every scenario of gittodocs-contracts (copied with provenance in tests/fixtures) must reach the
expected decision, exit code, error and request/download counts, except the documented stricter
deviations D-A1 and D-A2 and the M2/unknown-product scenarios, which this M1-only Action can never
issue (the product is fixed in the request path).
"""
from __future__ import annotations

import copy
import hashlib
import json
import unittest
from datetime import datetime

from support import FIX, OPENSSL, ROOT, ScriptedTransport, materialize, test_environment

from gittodocs_action import config
from gittodocs_action.wrapper import Request, Wrapper

ALLOWED_HEADERS = ["Authorization", "Gittodocs-Wrapper-Version", "User-Agent", "X-Request-Id"]
# Stricter than the contract, on purpose (see wrapper.py and README "Contract deviations").
DEVIATIONS = {
    "29-dev-key-on-production.json": {"decision": "fail", "exit_code": 21, "error": "unauthenticated",
                                      "authorization_calls": 0, "downloads": 0},  # D-A1
    "13b-unavailable-with-verified-cache.json": {"decision": "fail", "exit_code": 25, "error": "network_error",
                                                 "authorization_calls": 3, "downloads": 0},  # D-A2
}
# The request path always names gittodocs-engine (M1): scenarios about other products do not apply.
NOT_APPLICABLE = {"26-m2-product-not-entitled.json", "27-unknown-product.json", "31-cross-product-authorization.json"}
PROD_SCENARIOS = {"29-dev-key-on-production.json"}


def scenarios():
    for path in sorted((FIX / "scenarios").glob("*.json")):
        yield path.name, materialize(json.loads(path.read_text(encoding="utf-8")))


def environment_of(name, key):
    if name in PROD_SCENARIOS:
        return "prod"
    return "prod" if (key or "").startswith("gtd_live_") else "dev"


def replay(name, s, wrapper_version_override=None):
    ctx = s["context"]
    env_name = environment_of(name, ctx.get("api_key"))
    req = Request(environment=env_name, api_key=ctx.get("api_key") or "", engine_version=ctx["engine_version"],
                  runner_platform=ctx["runner_platform"], on_missing_key=ctx.get("on_missing_key", "fail"),
                  run_id=ctx.get("run_id", "1"))
    t = ScriptedTransport(s.get("authorization_responses", []), s.get("download_responses", []))
    now = datetime.fromisoformat(ctx["now"].replace("Z", "+00:00"))
    w = Wrapper(req, test_environment(env_name), t, openssl=OPENSSL, now=lambda: now, sleep=lambda _s: None)
    return w.run(), t


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 not available")
class ContractScenariosTest(unittest.TestCase):
    def test_fixture_provenance(self):
        lines = (FIX / "SHA256SUMS").read_text().splitlines()
        self.assertGreater(len(lines), 40)
        for line in lines:
            digest, rel = line.split(maxsplit=1)
            with self.subTest(rel):
                self.assertEqual(hashlib.sha256((FIX / rel).read_bytes()).hexdigest(), digest)
        self.assertIn("commit: 382f50a5310a309be2a9e5246f8b01461b33deea", (FIX / "SOURCE").read_text())

    def test_every_scenario(self):
        names = []
        for name, s in scenarios():
            names.append(name)
            with self.subTest(scenario=name):
                self.check(name, s)
        self.assertEqual(len(names), 43)

    def check(self, name, s):
        out, t = replay(name, copy.deepcopy(s))
        key = s["context"].get("api_key") or ""
        if name in NOT_APPLICABLE:
            for call in t.calls:
                self.assertIn(f"/products/{config.PRODUCT}/", call["url"])
            return
        exp = DEVIATIONS.get(name, s["expected"])
        self.assertEqual(out.decision, exp["decision"], f"{name}: {out.log}")
        self.assertEqual(out.exit_code, exp["exit_code"], f"{name}: {out.log}")
        if "error" in exp:
            self.assertEqual(out.error, exp["error"], f"{name}: {out.log}")
        self.assertEqual(len(t.calls), exp["authorization_calls"], name)
        self.assertEqual(out.downloads, exp["downloads"], name)
        if "log_contains" in exp and name not in DEVIATIONS:
            self.assertTrue(any(exp["log_contains"] in line for line in out.log), out.log)
        for call in t.calls:
            # Only the key, the wrapper version, a request id and the user agent leave the runner.
            self.assertTrue(call["url"].startswith("https://distribution.test.invalid/v1/products/gittodocs-engine/"))
            self.assertNotIn("?", call["url"])
            self.assertEqual(sorted(call["headers"]), ALLOWED_HEADERS)
            self.assertEqual(call["headers"]["Authorization"], f"Bearer {key}")
        for url in t.download_urls:
            self.assertNotIn(key or "\x00", url)
        for line in out.log:
            if key:
                self.assertNotIn(key, line)
                if config.KEY_RE.fullmatch(key):
                    self.assertNotIn(key.split("_")[3], line)
            self.assertNotIn("X-Amz-Signature", line)
            self.assertNotIn("https://", line)
        if out.decision == "run":
            self.assertTrue(out.release_id.startswith("rel_"))
            self.assertRegex(out.manifest_sha256, r"^[0-9a-f]{64}$")

    def test_deviations_are_stricter_than_the_contract(self):
        by = dict(scenarios())
        for name, exp in DEVIATIONS.items():
            with self.subTest(name):
                contract = by[name]["expected"]
                self.assertTrue(exp["decision"] == "fail")
                self.assertLessEqual(exp["authorization_calls"], contract["authorization_calls"])
                self.assertNotEqual(exp["exit_code"], 0)

    def test_not_applicable_scenarios_never_run_a_non_m1_engine(self):
        by = dict(scenarios())
        for name in NOT_APPLICABLE:
            with self.subTest(name):
                self.assertNotEqual(by[name]["context"].get("product", config.PRODUCT), config.PRODUCT)
                self.assertNotEqual(by[name]["expected"]["decision"], "run")


class OperationalConfigurationTest(unittest.TestCase):
    """The shipped configuration fails closed and never pins the contract TEST key."""

    def test_operational_trust_stores_hold_no_test_key(self):
        for env in config.ENVIRONMENTS:
            with self.subTest(env):
                e = config.load_environment(env)
                self.assertNotIn("gtd-release-0000-01", e.trust)
                self.assertNotIn("gtd-release-0000-91", e.trust)
                self.assertEqual(e.trust, {}, "no operational key reviewed yet (DIST-04-F)")

    def test_endpoints_are_unpublished_and_fail_closed(self):
        for env in config.ENVIRONMENTS:
            with self.subTest(env):
                self.assertIsNone(config.load_environment(env).endpoint)

    def test_prefixes_isolate_dev_and_prod(self):
        dev, prod = config.load_environment("dev"), config.load_environment("prod")
        self.assertEqual(prod.key_prefixes, ("gtd_live_",))
        self.assertNotIn("gtd_live_", dev.key_prefixes)
        self.assertFalse(set(dev.key_prefixes) & set(prod.key_prefixes))

    def test_contract_schemas_are_pinned(self):
        doc = json.loads((ROOT / "contract" / "engine-distribution.v0.schemas.json").read_text())
        self.assertEqual(doc["x-gittodocs-source"]["commit"], "382f50a5310a309be2a9e5246f8b01461b33deea")
        self.assertRegex(doc["x-gittodocs-source"]["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
