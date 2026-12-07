"""Contract scenarios of engine-distribution v0 replayed against the Action wrapper (DIST-04-B/C).

Every scenario of gittodocs-contracts (copied with provenance in tests/fixtures, SOURCE pins the
revision) must reach the expected decision, exit code, error, log hint and request/download counts.
There are no local deviations: D-A1 (environment selection) and D-A2 (no cached run) are part of the
contract (`x-gittodocs-wrapper-policy`, scenarios 13b, 13c, 29 and 29b). Only the M2/unknown-product
scenarios do not apply, because this M1-only Action can never issue them (the product is fixed in the
request path).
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

CONTRACT_COMMIT = "1fadc01921cf25ab5db2f60045a8185a2b1637e5"
SCENARIO_COUNT = 44
ALLOWED_HEADERS = ["Authorization", "Gittodocs-Wrapper-Version", "User-Agent", "X-Request-Id"]
# The request path always names gittodocs-engine (M1): scenarios about other products do not apply.
NOT_APPLICABLE = {"26-m2-product-not-entitled.json", "27-unknown-product.json", "31-cross-product-authorization.json"}
# Key environment segment -> Action environment whose pinned prefixes accept it (contract D-A1).
KEY_ENVIRONMENT = {"dev": "dev", "live": "prod"}
# Synthetic TEST deployment of the contract scenarios: never an operational environment of the Action.
TEST_DEPLOYMENT_PREFIXES = ("gtd_test_",)


def scenarios():
    for path in sorted((FIX / "scenarios").glob("*.json")):
        yield path.name, materialize(json.loads(path.read_text(encoding="utf-8")))


def wrapper_environment(ctx, selected=None):
    """The Action always selects an environment; scenarios without one are replayed as follows.

    * `environment` in the context (or `selected`): the pinned prefixes of that environment (D-A1 applies);
    * DEV/LIVE keys: the environment that accepts them, so the server stays the final authority (29b);
    * TEST, malformed or missing keys: the contract's synthetic TEST deployment (test-only prefixes).
    """
    name = selected or ctx.get("environment")
    if name is not None:
        return name, test_environment(name)
    key = ctx.get("api_key") or ""
    segment = key.split("_")[1] if config.KEY_RE.fullmatch(key) else None
    if segment in KEY_ENVIRONMENT:
        return KEY_ENVIRONMENT[segment], test_environment(KEY_ENVIRONMENT[segment])
    return "dev", test_environment("dev", key_prefixes=TEST_DEPLOYMENT_PREFIXES)


def replay(s, selected=None):
    ctx = s["context"]
    env_name, env = wrapper_environment(ctx, selected)
    req = Request(environment=env_name, api_key=ctx.get("api_key") or "", engine_version=ctx["engine_version"],
                  runner_platform=ctx["runner_platform"], on_missing_key=ctx.get("on_missing_key", "fail"),
                  run_id=ctx.get("run_id", "1"))
    t = ScriptedTransport(s.get("authorization_responses", []), s.get("download_responses", []))
    now = datetime.fromisoformat(ctx["now"].replace("Z", "+00:00"))
    w = Wrapper(req, env, t, openssl=OPENSSL, now=lambda: now, sleep=lambda _s: None)
    return w.run(), t


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 not available")
class ContractScenariosTest(unittest.TestCase):
    def test_fixture_provenance(self):
        lines = (FIX / "SHA256SUMS").read_text().splitlines()
        self.assertGreater(len(lines), 40)
        listed = set()
        for line in lines:
            digest, rel = line.split(maxsplit=1)
            listed.add(rel)
            with self.subTest(rel):
                self.assertEqual(hashlib.sha256((FIX / rel).read_bytes()).hexdigest(), digest)
        on_disk = {"./" + p.relative_to(FIX).as_posix() for p in FIX.rglob("*")
                   if p.is_file() and p.name not in ("SHA256SUMS", "SOURCE")}
        self.assertEqual(listed, on_disk, "every fixture file must be listed in SHA256SUMS")
        self.assertIn(f"commit: {CONTRACT_COMMIT}", (FIX / "SOURCE").read_text())

    def test_every_scenario(self):
        names = []
        for name, s in scenarios():
            names.append(name)
            with self.subTest(scenario=name):
                self.check(name, s)
        self.assertEqual(len(names), SCENARIO_COUNT)

    def check(self, name, s):
        out, t = replay(copy.deepcopy(s))
        key = s["context"].get("api_key") or ""
        if name in NOT_APPLICABLE:
            for call in t.calls:
                self.assertIn(f"/products/{config.PRODUCT}/", call["url"])
            return
        exp = s["expected"]
        self.assertEqual(out.decision, exp["decision"], f"{name}: {out.log}")
        self.assertEqual(out.exit_code, exp["exit_code"], f"{name}: {out.log}")
        if "error" in exp:
            self.assertEqual(out.error, exp["error"], f"{name}: {out.log}")
        self.assertEqual(len(t.calls), exp["authorization_calls"], name)
        self.assertEqual(out.downloads, exp["downloads"], name)
        if "log_contains" in exp:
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


    # --- scenarios changed by the contract revision 1fadc01 (DIST-04 fixture parity) -----------
    def test_scenario_13b_cache_never_replaces_a_new_authorization(self):
        s = dict(scenarios())["13b-unavailable-with-verified-cache.json"]
        self.assertTrue(s["context"].get("cache"), "13b must offer a cache that would verify")
        out, t = replay(copy.deepcopy(s))
        self.assertEqual((out.decision, out.exit_code, out.error), ("fail", 25, "network_error"), out.log)
        self.assertEqual((len(t.calls), out.downloads, t.download_urls), (3, 0, []))
        self.assertEqual((out.release_id, out.engine_path), ("", ""))
        self.assertTrue(any("a cached engine never replaces a new authorization" in line for line in out.log))

    def test_scenario_29_dev_key_is_refused_locally_on_prod(self):
        s = dict(scenarios())["29-dev-key-on-production.json"]
        self.assertEqual(s["context"]["environment"], "prod")
        out, t = replay(copy.deepcopy(s))
        self.assertEqual((out.decision, out.exit_code, out.error), ("fail", 21, "unauthenticated"), out.log)
        self.assertEqual((len(t.calls), out.downloads), (0, 0), "the DEV key must never reach prod")
        self.assertTrue(any("not accepted by the prod deployment" in line for line in out.log))

    def test_scenario_29b_server_remains_the_final_authority(self):
        s = dict(scenarios())["29b-dev-key-on-production-server.json"]
        self.assertNotIn("environment", s["context"])
        out, t = replay(copy.deepcopy(s))
        # The key passes the local check of the environment that accepts it and is still refused by the server.
        self.assertEqual((out.decision, out.exit_code, out.error), ("fail", 21, "unauthenticated"), out.log)
        self.assertEqual((len(t.calls), out.downloads), (1, 0))
        self.assertEqual(t.calls[0]["headers"]["Authorization"], f"Bearer {s['context']['api_key']}")

    def test_scenario_29b_never_reaches_prod_from_the_action(self):
        # The Action always selects an environment (default prod): the 29b key is refused before any request.
        s = dict(scenarios())["29b-dev-key-on-production-server.json"]
        out, t = replay(copy.deepcopy(s), selected=config.DEFAULT_ENVIRONMENT)
        self.assertEqual((out.exit_code, out.error, len(t.calls)), (21, "unauthenticated", 0), out.log)

    def test_29_and_29b_share_one_outcome_without_environment_enumeration(self):
        by = dict(scenarios())
        local, server = replay(copy.deepcopy(by["29-dev-key-on-production.json"]))[0], \
            replay(copy.deepcopy(by["29b-dev-key-on-production-server.json"]))[0]
        self.assertEqual((local.exit_code, local.error), (server.exit_code, server.error))

    def test_test_keys_are_accepted_by_no_operational_environment(self):
        # The scenarios use gtd_test_ keys only against the synthetic TEST deployment of this suite.
        s = dict(scenarios())["01-valid-key-active-license.json"]
        self.assertTrue(s["context"]["api_key"].startswith("gtd_test_"))
        for env in config.ENVIRONMENTS:
            with self.subTest(env):
                out, t = replay(copy.deepcopy(s), selected=env)
                self.assertEqual((out.exit_code, out.error, len(t.calls)), (21, "unauthenticated", 0), out.log)

    def test_no_cached_run_in_any_scenario(self):
        for name, s in scenarios():
            if s["context"].get("cache"):
                with self.subTest(name):
                    self.assertNotEqual(s["expected"]["decision"], "run")
                    out, _ = replay(copy.deepcopy(s))
                    self.assertNotEqual(out.decision, "run", out.log)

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
        self.assertEqual(dev.key_prefixes, ("gtd_dev_",))
        self.assertFalse(set(dev.key_prefixes) & set(prod.key_prefixes))
        for env in (dev, prod):
            # Contract: synthetic test keys are rejected by every deployment.
            self.assertNotIn("gtd_test_", env.key_prefixes)

    def test_contract_schemas_are_pinned(self):
        doc = json.loads((ROOT / "contract" / "engine-distribution.v0.schemas.json").read_text())
        self.assertEqual(doc["x-gittodocs-source"]["commit"], CONTRACT_COMMIT)
        self.assertRegex(doc["x-gittodocs-source"]["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
