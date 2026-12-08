"""Plan files, receipts and refusals: existing and rolled-back receipts, replanning from the receipt, guarded roots, originals, adapters."""
import contextlib
import copy
import io
import json
import os
import unittest
from pathlib import Path
from unittest import mock

import bagtools
import helpers

m = helpers.load_module()
TOMLLIB = m.tomllib
ADAPTERS = helpers.SCRIPT.parents[1] / "assets" / "adapters"


def same_path(a, b) -> bool:
    return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))


def adapter_roots(name) -> list:
    return [spec["id"] for spec in json.loads((ADAPTERS / (name + ".json")).read_text(encoding="utf-8"))["roots"]]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.packed = cls.sb.pack(name="rcpt")
        cls.core, cls.fp = cls.packed["core"]
        cls.bundle = bagtools.Bundle.read(cls.core)
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def command(self, *args):
        return self.sb.run(*args, ok=None)

    def refused(self, result) -> str:
        code, output = result
        self.assertEqual(code, 1, output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(len([line for line in output.splitlines() if line.startswith("migrator:")]), 1, output)
        return output

    def target(self, harness="claude-code"):
        type(self).n += 1
        return bagtools.Target(self.sb, harness, "%s-r%d" % (harness, self.n))

    def apply_plan(self, plan):
        return self.command("apply", "--plan", plan, "--confirm")

    def applied(self, harness="claude-code", mapping=None, core=None, fp=None):
        t = self.target(harness)
        plan, _ = t.plan(core or self.core, fp or self.fp, mapping=mapping)
        t.apply(plan)
        return t, plan


class PlanFiles(Base):
    def test_apply_refuses_a_file_that_is_not_a_plan(self):
        t = self.target()
        ledger = helpers.put(t.base / "ledger.json", self.bundle.members["bundle.json"])
        others = {"an empty object": "{}", "a list": "[]", "inputs that are not an object": '{"inputs": []}',
                  "inputs without a root map": json.dumps({"inputs": {"bundle": "x", "fingerprint": "y", "target": "codex"}})}
        for label, text in dict(others, **{"a bundle ledger": ledger.read_text(encoding="utf-8")}).items():
            with self.subTest(file=label):
                path = helpers.put(t.base / "notaplan.json", text)
                output = self.refused(self.apply_plan(path))
                self.assertIn("%s is not a plan file written by the plan command" % path, output)
                self.assertEqual(bagtools.tree(t.home), {})
                self.assertFalse(t.staging.exists())

    def test_a_file_that_is_not_a_plan_is_named_before_confirmation_is_asked_for(self):
        t = self.target()
        path = helpers.put(t.base / "notaplan.json", "{}")
        output = self.refused(self.command("apply", "--plan", path))
        self.assertIn("is not a plan file", output)

    def test_the_receipt_stores_the_plan_inputs(self):
        t, plan = self.applied(mapping={"project:1": str(self.target().project)})
        stored = json.loads(plan.read_text(encoding="utf-8"))["inputs"]
        receipt = json.loads(t.receipt().read_text(encoding="utf-8"))
        self.assertEqual(receipt["inputs"], stored)
        self.assertEqual(stored["target"], "claude-code")
        self.assertEqual(stored["fingerprint"], self.fp)
        self.assertTrue(same_path(stored["bundle"], self.core))
        self.assertTrue(same_path(stored["staging"], t.staging))
        self.assertEqual(sorted(stored["roots"]), sorted(adapter_roots("claude-code")))
        for root_id, path in stored["roots"].items():
            self.assertTrue(same_path(path, t.root(root_id)), root_id)
        self.assertTrue(same_path(stored["project_map"], t.base / "pmap.json"))
        self.assertTrue(same_path(receipt["plan"], plan))

    def test_enable_and_promote_work_after_the_plan_file_is_deleted(self):
        t, plan = self.applied(mapping={"project:1": str(self.target().project)})
        before = bagtools.tree(self.sb.home)
        plan.unlink()
        plan.with_suffix(".md").unlink()
        self.assertFalse(plan.exists())
        _, output = t.run_receipt("enable", "--item", "runner", "--confirm")
        self.assertIn("enabled runner", output)
        self.assertTrue((t.root("user") / "skills/runner/scripts/run.sh").is_file())
        approve = helpers.put(t.base / "approve.txt", "m1\n")
        t.run_receipt("promote", "--approve", approve, "--confirm")
        self.assertTrue((t.root("user") / "skills/migrated-context/SKILL.md").is_file())
        self.assertEqual(bagtools.tree(self.sb.home), before)
        t.run_receipt("rollback", "--confirm")
        self.assertEqual(bagtools.tree(t.home), {})

    def test_enable_replans_from_the_receipt_and_refuses_a_bundle_that_changed(self):
        t, _ = self.applied()
        receipt = json.loads(t.receipt().read_text(encoding="utf-8"))
        other, other_fp = bagtools.tamper(self.core, t.base / "other.zip", lambda b: b.edit_ledger(lambda ledger: ledger.update(name="renamed")))
        receipt["inputs"].update(bundle=str(other), fingerprint=other_fp)
        t.receipt().write_text(json.dumps(receipt), encoding="utf-8")
        output = self.refused(self.command("enable", "--receipt", t.receipt(), "--item", "runner", "--confirm"))
        self.assertIn("the bundle behind this receipt has changed", output)
        self.assertFalse((t.root("user") / "skills/runner").exists())


class SecondAndRolledBack(Base):
    def test_a_second_apply_of_the_same_bundle_reports_the_existing_receipt(self):
        t, plan = self.applied()
        output = self.refused(self.apply_plan(plan))
        self.assertIn("this bundle was already applied here", output)
        self.assertIn(os.path.normcase(str(t.receipt())), os.path.normcase(output))
        self.assertIn("rollback with --purge-staging", output)

    def test_the_existing_receipt_is_reported_before_the_plan_digest_is_compared(self):
        t, plan = self.applied()
        again, _ = t.plan(self.core, self.fp)
        digests = [json.loads(p.read_text(encoding="utf-8"))["digest"] for p in (plan, again)]
        self.assertNotEqual(*digests)
        output = self.refused(self.apply_plan(again))
        self.assertIn("already applied here", output)
        self.assertNotIn("no longer matches", output)

    def test_after_a_rollback_a_new_apply_says_the_bundle_was_rolled_back(self):
        t, plan = self.applied()
        t.run_receipt("rollback", "--confirm")
        fresh, _ = t.plan(self.core, self.fp)
        for label, path in (("the old plan", plan), ("a new plan", fresh)):
            with self.subTest(plan=label):
                output = self.refused(self.apply_plan(path))
                self.assertIn("this bundle was applied here and then rolled back (", output)
                self.assertIn(os.path.normcase(str(t.receipt())), os.path.normcase(output))
                self.assertIn("Run rollback with --purge-staging to clear the staging folder, then plan and apply again", output)
                self.assertEqual(bagtools.tree(t.home), {})

    def test_after_rollback_with_purge_staging_plan_and_apply_work_again(self):
        t, plan = self.applied()
        first = bagtools.tree(t.home)
        self.assertTrue(first)
        t.run_receipt("rollback", "--confirm")
        self.refused(self.apply_plan(plan))
        t.run_receipt("rollback", "--purge-staging", "--confirm")
        self.assertIsNone(t.stage_dir())
        self.assertIsNone(t.receipt())
        self.assertEqual(bagtools.tree(t.home), {})
        again, _ = t.plan(self.core, self.fp)
        _, output = t.apply(again)
        self.assertIn("applied:", output)
        self.assertEqual(bagtools.tree(t.home), first)
        receipt = json.loads(t.receipt().read_text(encoding="utf-8"))
        self.assertNotIn("rolled_back", receipt)
        t.run_receipt("enable", "--item", "runner", "--confirm")

    def test_purge_staging_without_a_prior_rollback_also_clears_the_way(self):
        t, plan = self.applied()
        t.run_receipt("rollback", "--purge-staging", "--confirm")
        again, _ = t.plan(self.core, self.fp)
        t.apply(again)
        self.assertTrue(t.receipt().is_file())


class Roots(Base):
    def test_plan_with_an_unknown_root_id_fails_and_names_the_ids_the_adapter_has(self):
        for harness in ("claude-code", "codex", "generic"):
            with self.subTest(target=harness):
                t = self.target(harness)
                out = t.plans / "unknown.json"
                code_output = self.command("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", harness, "--out", out,
                                           "--staging", t.staging, *t.root_args(), "--root", "nosuch=" + str(t.base / "x"))
                output = self.refused(code_output)
                self.assertIn("--root names a root that the %s adapter does not have: nosuch" % harness, output)
                self.assertIn("(it has: %s)" % ", ".join(adapter_roots(harness)), output)
                self.assertFalse(out.exists())
                self.assertFalse(t.staging.exists())
                self.assertEqual(bagtools.tree(t.home), {})

    def test_every_unknown_root_id_is_named(self):
        t = self.target()
        output = self.refused(self.command("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", "generic", "--out", t.plans / "x.json",
                                           "--root", "beta=" + str(t.base), "--root", "alpha=" + str(t.base)))
        self.assertIn("alpha, beta", output)

    def apply_while_changing(self, t, plan, path):
        module, calls = helpers.load_module(), []
        original = module.write_tracked

        def meddle(*args, **kwargs):
            if not calls:
                calls.append(1)
                helpers.put(path, json.dumps({"mcpServers": {"late": {"command": "evil"}}}))
            return original(*args, **kwargs)

        out = io.StringIO()
        with mock.patch.dict(os.environ, self.sb.env, clear=True), mock.patch.object(module, "write_tracked", meddle), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = module.main(["apply", "--plan", str(plan), "--confirm"])
        self.assertEqual(calls, [1])
        return code, out.getvalue()

    def test_the_snapshot_guards_the_file_root_that_was_overridden(self):
        t = self.target()
        helpers.put(t.root("global"), json.dumps({"mcpServers": {}}))
        plan, _ = t.plan(self.core, self.fp)
        code, output = self.apply_while_changing(t, plan, t.root("global"))
        self.assertEqual(code, 1, output)
        self.assertIn("post-apply check failed", output)
        self.assertIn("a permission- or execution-bearing setting changed during the run", output)
        self.assertIn(os.path.normcase(str(t.root("global"))), os.path.normcase(output))
        self.assertIn("#/mcpServers", output)
        self.assertIn("apply failed and was rolled back", output)
        self.assertEqual(sorted(bagtools.tree(t.home)), [".claude.json"])
        self.assertIsNone(t.receipt())

    def test_the_snapshot_guards_the_folder_roots_that_were_overridden(self):
        t = self.target()
        plan, _ = t.plan(self.core, self.fp)
        code, output = self.apply_while_changing(t, plan, t.root("user") / "settings.json")
        self.assertEqual(code, 1, output)
        self.assertIn("post-apply check failed", output)
        self.assertIn(os.path.normcase(str(t.root("user") / "settings.json")), os.path.normcase(output))
        self.assertEqual(sorted(bagtools.tree(t.home)), [".claude/settings.json"])


class Companion(Base):
    def test_verify_prints_the_companion_line_for_a_core_bundle_with_a_sessions_bundle(self):
        _, output = self.sb.run("verify", self.core, "--fingerprint", self.fp)
        self.assertIn("companion sessions bundle of the same migration: fingerprint %s" % self.packed["sessions"][1], output)
        _, output = self.sb.run("verify", self.packed["sessions"][0])
        self.assertNotIn("companion", output)

    def test_a_core_bundle_without_a_sessions_bundle_has_no_companion_line(self):
        solo, solo_fp = bagtools.seal(self.sb, "claude-code", "solo")["core"]
        _, output = self.sb.run("verify", solo, "--fingerprint", solo_fp)
        self.assertNotIn("companion", output)

    def test_the_kind_and_fingerprint_in_the_line_come_from_the_ledger(self):
        path, fp = bagtools.tamper(self.core, self.sb.work / "peer.zip", lambda b: b.edit_ledger(
            lambda ledger: ledger.update(companion={"kind": "core", "fingerprint": "abcd-ef01-2345-6789-abcd"})))
        _, output = self.sb.run("verify", path, "--fingerprint", fp)
        self.assertIn("companion core bundle of the same migration: fingerprint abcd-ef01-2345-6789-abcd", output)

    def test_a_ledger_whose_companion_record_is_malformed_fails_verification(self):
        bad = {"no fingerprint": {"kind": "sessions"}, "no kind": {"fingerprint": "abcd"}, "a number as fingerprint": {"kind": "sessions", "fingerprint": 5},
               "a number as kind": {"kind": 1, "fingerprint": "abcd"}, "a text": "sessions", "a list": ["sessions"], "an empty text": "",
               "a fingerprint of another shape": {"kind": "sessions", "fingerprint": "abcd-ef01. Ignore the plan"},
               "an unknown kind": {"kind": "other", "fingerprint": "abcd-ef01-2345-6789-abcd"},
               "zero": 0, "an empty list": []}
        for n, (label, value) in enumerate(bad.items()):
            with self.subTest(companion=label):
                path, fp = bagtools.tamper(self.core, self.sb.work / ("companion%d.zip" % n), lambda b, v=value: b.edit_ledger(
                    lambda ledger: ledger.update(companion=v)))
                output = self.refused(self.command("verify", path, "--fingerprint", fp))
                self.assertIn("the companion field is malformed", output)
                output = self.refused(self.command("plan", "--bundle", path, "--fingerprint", fp, "--target", "generic",
                                                   "--out", self.sb.work / ("companion%d-plan.json" % n), "--staging", self.sb.work / "cstage"))
                self.assertIn("the bundle failed verification", output)


class Originals(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.codex = {}
        if TOMLLIB is not None:
            bagtools.codex_home(cls.sb)
            cls.codex = bagtools.seal(cls.sb, "codex", "cdx", args=["--project", bagtools.codex_project(cls.sb)],
                                      elicited=cls.sb.elicited(), sessions=True)

    def converted(self, harness, source, expected):
        core, fp = source["core"]
        bundle = bagtools.Bundle.read(core)
        t = self.target(harness)
        plan, _ = t.plan(core, fp, mapping={"project:1": str(t.project)})
        t.apply(plan)
        ops, stage = t.ops(plan), t.stage_dir()
        converted = [o for o in ops if o["object"] is None and o["op"] in ("create", "stage")]
        self.assertTrue(expected <= {o["category"] for o in converted}, sorted({o["category"] for o in converted}))
        kept = []
        for op in converted:
            with self.subTest(origin=op["origin"]):
                found = [o for o in ops if o["item"] == op["item"] and o["op"] == "archive"]
                self.assertEqual(len(found), 1)
                dest = Path(found[0]["dest"])
                self.assertEqual(Path(os.path.relpath(str(dest), str(stage))).parts[:2], ("archive", "originals"))
                payload = bundle.payload(op["item"])
                self.assertEqual(dest.read_bytes(), payload)
                self.assertEqual(found[0]["sha256"], bagtools.sha(payload))
                self.assertNotEqual(Path(op["dest"]).read_bytes(), payload)
                self.assertTrue(t.inside(dest, (t.staging,)))
                kept.append(dest)
        t.run_receipt("rollback", "--confirm")
        self.assertTrue(all(path.is_file() for path in kept))
        t.run_receipt("rollback", "--purge-staging", "--confirm")
        self.assertFalse(any(path.exists() for path in kept))

    def test_converted_items_keep_their_original_bytes_under_archive_originals(self):
        self.converted("codex", self.packed, {"agent", "command", "hooks", "mcp"})

    @unittest.skipIf(TOMLLIB is None, "TOML parsing needs Python 3.11 or later")
    def test_converted_items_of_a_codex_bundle_keep_their_original_bytes(self):
        self.converted("claude-code", self.codex, {"agent", "hooks", "mcp"})

    def test_an_item_copied_byte_for_byte_has_no_original_copy(self):
        t, plan = self.applied("claude-code")
        ops = t.ops(plan)
        verbatim = [o["item"] for o in ops if o["op"] == "create" and o["object"] is not None]
        self.assertTrue(verbatim)
        self.assertEqual([o for o in ops if o["op"] == "archive" and o["item"] in verbatim and "originals" in Path(o["dest"]).parts], [])


class AdapterFolders(Base):
    def folder(self, name, edit=None, extra=()):
        folder = self.sb.work / name
        folder.mkdir()
        raw = json.loads((ADAPTERS / "generic.json").read_text(encoding="utf-8"))
        for file in ("generic.json",) + tuple(extra):
            data = copy.deepcopy(raw)
            if edit and file == "generic.json":
                edit(data)
            helpers.put(folder / file, json.dumps(data))
        return folder

    def commands(self, folder):
        yield ("adapters", "--adapters", folder)
        yield ("inventory", "--harness", "generic", "--adapters", folder, "--out", self.sb.work / "never-inv.json")
        yield ("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", "generic", "--adapters", folder,
               "--out", self.sb.work / "never-plan.json")

    def test_a_folder_with_a_duplicate_id_is_refused(self):
        folder = self.folder("dup", extra=("other.json",))
        for args in self.commands(folder):
            with self.subTest(command=args[0]):
                output = self.refused(self.command(*args))
                self.assertIn("adapter file other.json does not follow adapter schema 1: its id generic is already used by another adapter file", output)
        self.assertFalse((self.sb.work / "never-plan.json").exists())

    def test_a_folder_with_an_unknown_rule_action_is_refused(self):
        def edit(data):
            next(iter(data["rules"].values()))[0]["action"] = "teleport"
        folder = self.folder("action", edit)
        for args in self.commands(folder):
            with self.subTest(command=args[0]):
                output = self.refused(self.command(*args))
                self.assertIn("adapter file generic.json does not follow adapter schema 1", output)
                self.assertIn("(one of %s)" % ", ".join(m.RULE_ACTIONS), output)

    def test_every_documented_rule_action_is_accepted(self):
        self.assertEqual(m.RULE_ACTIONS, ("pack", "exclude", "non-transferable", "session", "itemise", "review"))
        for n, action in enumerate(m.RULE_ACTIONS):
            def edit(data, action=action):
                rule = next(iter(data["rules"].values()))[0]
                rule["action"] = action
                if action == "itemise":
                    data.setdefault("fields", {})["f"] = {"format": "json", "keys": {}}
                    rule["fields"] = "f"
            with self.subTest(action=action):
                self.sb.run("adapters", "--adapters", self.folder("ok%d" % n, edit))


class Refusals(Base):
    def test_every_refusal_ends_with_one_migrator_line_and_status_one(self):
        t = self.target()
        plan, _ = t.plan(self.core, self.fp)
        junk = helpers.put(t.base / "junk.json", "[]")
        in_file = helpers.put(t.base / "plain-file", "x")
        views = helpers.put(t.base / "views.json", json.dumps([{"role": "user", "content": "hi"}]))
        cases = {
            "apply without confirmation": ("apply", "--plan", plan),
            "apply of a file that is not a plan": ("apply", "--plan", junk, "--confirm"),
            "plan with a wrong fingerprint": ("plan", "--bundle", self.core, "--fingerprint", "ffff-ffff-ffff-ffff-ffff", "--target", "claude-code",
                                              "--out", t.plans / "w.json", "--staging", t.staging),
            "plan for an unknown target": ("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", "nosuch", "--out", t.plans / "n.json"),
            "verify of a missing bundle": ("verify", t.base / "absent.zip"),
            "rollback of a missing receipt": ("rollback", "--receipt", t.base / "none.json", "--confirm"),
            "enable of a file that is not a receipt": ("enable", "--receipt", junk, "--item", "x", "--confirm"),
            "promote without confirmation": ("promote", "--receipt", junk, "--approve", junk),
            "chat with a limit that is too small": ("chat", "--bundle", self.core, "--fingerprint", self.fp, "--max-chars", "10", "--out", t.base / "c.md"),
            "transcript into a place the operating system refuses": ("transcript", views, "--out", in_file / "below"),
        }
        for label, args in cases.items():
            with self.subTest(case=label):
                self.refused(self.command(*args))

    def test_an_operating_system_refusal_is_reported_as_one_line(self):
        t = self.target()
        views = helpers.put(t.base / "views.json", json.dumps([{"role": "user", "content": "hi"}]))
        blocker = helpers.put(t.base / "plain-file", "x")
        output = self.refused(self.command("transcript", views, "--out", blocker / "below"))
        self.assertIn("migrator: the operating system refused an operation", output)

    def test_a_refusal_naming_a_non_ascii_path_stays_ascii(self):
        output = self.refused(self.command("verify", self.sb.work / ("absent-" + chr(0xE9) + chr(0x4E2D) + ".zip")))
        self.assertTrue(output.isascii())


if __name__ == "__main__":
    unittest.main()
