from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOW = REPO / ".github/workflows/update.yml"
VERIFY = REPO / "tools/verify.py"


def workflow_env_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def verify_env_defaults() -> dict[str, str]:
    text = VERIFY.read_text(encoding="utf-8")
    out: dict[str, str] = {}
    for m in re.finditer(
        r'os\.getenv\(\s*"(VERIFY_[A-Z0-9_]+)"\s*,\s*"([^"]*)"\s*\)', text
    ):
        out[m.group(1)] = m.group(2)
    return out


def workflow_overrides() -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(
        r"^\s*(VERIFY_[A-Z0-9_]+):\s*(.+?)\s*$", workflow_env_text(), re.M
    ):
        name, value = m.group(1), m.group(2)
        lits = re.findall(r"['\"](\d*\.?\d+)['\"]", value)
        if lits:
            out[name] = lits[-1]
    return out


class WorkflowDoesNotRestateCodeDefaultsTests(unittest.TestCase):
    def test_workflow_exists(self):
        self.assertTrue(WORKFLOW.is_file(), f"missing {WORKFLOW}")

    def test_workflow_floor_matches_code_floor(self):
        defaults = verify_env_defaults()
        self.assertIn("VERIFY_MIN_SPEED_MB_S", defaults, "verify.py lost its floor env")
        code_floor = float(defaults["VERIFY_MIN_SPEED_MB_S"])
        self.assertGreaterEqual(
            code_floor, 1.0,
            "the published speed floor is the user-visible contract; do not lower it",
        )
        pinned = workflow_overrides().get("VERIFY_MIN_SPEED_MB_S")
        if pinned is not None:
            self.assertEqual(
                float(pinned), code_floor,
                "update.yml pins VERIFY_MIN_SPEED_MB_S to a different value than "
                "verify.py defaults to; the workflow wins at runtime, so the code "
                "default is what never gets used",
            )

    def test_no_verify_env_is_pinned_to_a_conflicting_literal(self):
        defaults = verify_env_defaults()
        pinned = workflow_overrides()
        conflicts = []
        for name, workflow_value in sorted(pinned.items()):
            if name not in defaults:
                continue
            try:
                if float(workflow_value) != float(defaults[name]):
                    conflicts.append(
                        f"{name}: workflow={workflow_value} verify.py={defaults[name]}"
                    )
            except ValueError:
                continue
        self.assertEqual(
            conflicts, [],
            "workflow env conflicts with verify.py defaults; the workflow wins:\n  "
            + "\n  ".join(conflicts),
        )

    def test_concurrency_knobs_keep_their_proven_values(self):
        text = workflow_env_text()
        self.assertIn("VERIFY_SPEED_CONCURRENCY", text)
        self.assertRegex(text, r"VERIFY_SPEED_CONCURRENCY:.*\|\|\s*'40'")
        self.assertRegex(text, r"VERIFY_LIMIT:.*\|\|\s*'0'")


def dispatch_input_defaults() -> dict[str, str]:
    out: dict[str, str] = {}
    text = workflow_env_text()
    start = text.find("workflow_dispatch:")
    block = text[start:] if start != -1 else text
    current = None
    for line in block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        if indent == 6 and stripped.endswith(":"):
            current = stripped[:-1].strip()
            continue
        if current and indent >= 8:
            m = re.match(r"default:\s*['\"]?([^'\"\n]+?)['\"]?\s*$", stripped)
            if m:
                out[current] = m.group(1).strip()
                current = None
    return out


class DispatchInputDefaultsMatchCodeTests(unittest.TestCase):

    def test_min_speed_input_default_matches_verify_floor(self):
        defaults = verify_env_defaults()
        self.assertIn("VERIFY_MIN_SPEED_MB_S", defaults)
        code_floor = float(defaults["VERIFY_MIN_SPEED_MB_S"])
        inputs = dispatch_input_defaults()
        self.assertIn(
            "min_speed_mb_s", inputs,
            "workflow_dispatch lost its min_speed_mb_s input",
        )
        self.assertEqual(
            float(inputs["min_speed_mb_s"]), code_floor,
            f"workflow_dispatch default min_speed_mb_s={inputs['min_speed_mb_s']} "
            f"but verify.py floors at {code_floor}; with no inputs supplied the "
            "default wins and the `||` fallback on the env line never runs",
        )

    def test_floor_is_never_below_one_mb_s_in_either_layer(self):
        code_floor = float(verify_env_defaults()["VERIFY_MIN_SPEED_MB_S"])
        input_floor = float(dispatch_input_defaults()["min_speed_mb_s"])
        for label, value in (("verify.py", code_floor), ("workflow_dispatch", input_floor)):
            self.assertGreaterEqual(
                value, 1.0,
                f"{label} floor {value} is below the published 1.0 MB/s contract",
            )

    def test_no_dispatch_input_default_contradicts_its_env_line(self):
        env_pins = workflow_overrides()
        problems = []
        for input_name, default in sorted(dispatch_input_defaults().items()):
            env_name = "VERIFY_" + input_name.upper()
            if env_name not in env_pins:
                continue
            try:
                if float(default) != float(env_pins[env_name]):
                    problems.append(
                        f"{input_name}: input default={default} env line={env_pins[env_name]}"
                    )
            except ValueError:
                continue
        self.assertEqual(
            problems, [],
            "an input default contradicts the env line reading it:\n  "
            + "\n  ".join(problems),
        )


class ScheduleOrderingTests(unittest.TestCase):

    WORKFLOWS = REPO / ".github/workflows"
    PRODUCER = WORKFLOWS / "update.yml"
    CONSUMER = WORKFLOWS / "probe-egress.yml"
    HEARTBEAT = REPO / "workers" / "proxy-pipeline-heartbeat" / "wrangler.json"

    def schedule_crons(self, path: Path) -> list[int]:
        minutes = []
        in_schedule = False
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped == "on:":
                in_schedule = False
            if stripped == "schedule:":
                in_schedule = True
                continue
            if in_schedule:
                if stripped and not stripped.startswith(("#", "-")):
                    break
                if (m := re.search(r'^- cron:\s*"?([^"\n]+?)"?\s*$', stripped)):
                    fields = m.group(1).split()
                    self.assertEqual(len(fields), 5,
                                     f"{path.name}: cron {m.group(1)!r} is not a 5-field "
                                     "expression; this test only understands 'min * * * *'",
                                     )
                    for part in fields[0].split(","):
                        self.assertRegex(
                            part.strip(), r"^\d+$",
                            f"{path.name}: minute field {part!r} is not a literal",
                        )
                        minutes.append(int(part))
        return minutes

    def test_no_github_schedule_remains(self):
        for path in (self.PRODUCER, self.CONSUMER):
            self.assertTrue(path.is_file(), f"missing {path}")
            self.assertEqual(
                self.schedule_crons(path), [],
                f"{path.name} has a GitHub schedule: cron again; the Cloudflare "
                "heartbeat must stay the ONLY activator of the pipeline",
            )

    def test_cloudflare_heartbeat_is_the_sole_clock(self):
        self.assertTrue(
            self.HEARTBEAT.is_file(),
            "workers/proxy-pipeline-heartbeat/wrangler.json is missing; "
            "nothing left to wake the pipeline",
        )
        text = self.HEARTBEAT.read_text(encoding="utf-8")
        self.assertRegex(
            text, r'"\*/30 \* \* \* \*"',
            "the Cloudflare heartbeat must stay on a */30 cron; a faster beat "
            "lands mid-chain, and a slower one leaves the published pool stale",
        )
        producer = self.PRODUCER.read_text(encoding="utf-8")
        self.assertIn("types: [update-now, update-proxy-database]", producer,
                      "update.yml must keep the repository_dispatch types the "
                      "heartbeat posts (update-now)")
        self.assertFalse(
            (self.WORKFLOWS / "freshness-watchdog.yml").exists(),
            "the freshness watchdog is gone by design: the beat goes straight "
            "to update.yml, which chains its own probe. Re-adding a second "
            "dispatch path is the bug this replaced.",
        )

    def test_probe_has_no_own_activator(self):
        consumer = self.CONSUMER.read_text(encoding="utf-8")
        self.assertEqual(
            self.schedule_crons(self.CONSUMER), [],
            "probe-egress.yml has its own cron again; the chain (update.yml "
            "dispatches it after publish) was broken",
        )
        in_on = False
        saw_rd = False
        for line in consumer.splitlines():
            stripped = line.strip()
            if stripped == "on:":
                in_on = True
                continue
            if in_on:
                if stripped and not stripped.startswith(("#", "-")):
                    break
                if stripped.startswith("repository_dispatch"):
                    saw_rd = True
        self.assertFalse(
            saw_rd,
            "probe-egress.yml has a repository_dispatch trigger; only the "
            "update.yml chain may start it",
        )

    def test_update_dispatches_the_probe(self):
        text = self.PRODUCER.read_text(encoding="utf-8")
        self.assertIn("gh workflow run probe-egress.yml", text,
                      "update.yml must chain the probe after publish; without "
                      "it the health index is only as old as the last manual probe")
        self.assertIn("gh workflow run probe-egress.yml --ref main", text)

    def test_update_has_actions_permission_for_the_dispatch(self):
        text = self.PRODUCER.read_text(encoding="utf-8")
        self.assertRegex(text, r"actions:\s*write",
                         "update.yml needs actions:write for `gh workflow run`")
    def test_probe_notes_a_stale_pool_but_keeps_probing(self):
        text = self.CONSUMER.read_text(encoding="utf-8")
        self.assertIn("age=", text, "the pool-age note was removed; keep it")
        self.assertIn("enriched-configs.json", text)
        self.assertNotIn(
            "REFUSING TO PROBE", text,
            "probe-egress.yml must not hard-refuse a stale pool; the rolling "
            "union plus the next beat make refusing a foot-gun (2026-10-01)",
        )
        self.assertNotIn(
            "sys.exit", text,
            "the staleness step must not sys.exit; only an unparseable pool may "
            "crash the run, and that is a parse error, not an age gate",
        )

    def test_probe_carry_over_is_wired(self):
        text = self.CONSUMER.read_text(encoding="utf-8")
        self.assertIn(
            "egress-health.json", text,
            "the Fetch step must download the previous health index for the union",
        )
        self.assertRegex(
            text, r"PREVIOUS_HEALTH:\s*verify-output/previous-egress-health.json",
            "the probe step must point PREVIOUS_HEALTH at the fetched index",
        )
        self.assertIn(
            "egress-history.json", text,
            "the Fetch step must download the previous egress history",
        )
        self.assertRegex(
            text,
            r"PREVIOUS_HISTORY:\s*verify-output/previous-egress-history.json",
            "the probe step must point PREVIOUS_HISTORY at the fetched history",
        )
        self.assertIn("path: 'egress-history.json'", text)
        self.assertIn(
            "readFileSync('probe-output/egress-history.json')", text,
            "the updated egress history must be published to gh-pages",
        )
        self.assertIn(
            "MUSE_SUPPORTED_COUNTRIES: ${{ vars.MUSE_SUPPORTED_COUNTRIES }}",
            text,
            "the supported-country override must come from the Actions "
            "variable so region expansion needs no code change",
        )

    def test_probe_publishes_enriched_reachability_signals(self):
        text = self.CONSUMER.read_text(encoding="utf-8")
        self.assertIn("path: 'enriched-configs.json'", text)
        self.assertIn(
            "local: 'verify-output/enriched-configs.json'", text,
            "the updated enriched configs must be published to gh-pages",
        )

if __name__ == "__main__":
    unittest.main()
