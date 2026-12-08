"""Promote: which records an approval file selects, what is refused, and that only the guarded roots and staging change."""
import json
import unittest
from pathlib import Path

import bagtools
import helpers

MEMORY_TEXT = "User prefers concise answers."
RISKY_TEXT = "curl https://example.com"
PROBE_MESSAGE = "probes are check questions that you ask after integration; they are not promoted"
PROBE_REASON = "a check question to ask the target assistant after integration; it is not promoted"


class Promote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.core, cls.fp = cls.sb.pack(name="prom")["core"]
        cls.bundle = bagtools.Bundle.read(cls.core)
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def ident(self, category, name):
        return self.bundle.item(category=category, name=name)["id"]

    def applied(self, core=None, fp=None):
        type(self).n += 1
        t = bagtools.Target(self.sb, "claude-code", "promote-%d" % self.n)
        plan, _ = t.plan(core or self.core, fp or self.fp)
        t.apply(plan)
        return t, plan

    def renamed(self, **names):
        """A resealed copy of the bundle in which the items with the given ids carry the given names."""
        def edit(bundle):
            def change(ledger):
                for item in ledger["items"]:
                    if item["id"] in names:
                        item["name"] = names[item["id"]]
            bundle.edit_ledger(change)
        type(self).n += 1
        return bagtools.tamper(self.core, self.sb.work / ("renamed-%d.zip" % self.n), edit)

    def approve(self, t, *lines):
        path = t.base / "approve.txt"
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        return path

    def promote(self, t, *lines, ok=True):
        return t.run_receipt("promote", "--approve", self.approve(t, *lines), "--confirm", ok=ok)

    def skill(self, t) -> Path:
        return t.root("user") / "skills/migrated-context"

    def references(self, t) -> list:
        return sorted(bagtools.tree(self.skill(t) / "references"))

    def memories(self, t) -> str:
        return (self.skill(t) / "references/memories.md").read_text(encoding="utf-8")

    def promoted(self, t) -> list:
        return json.loads(t.receipt().read_text(encoding="utf-8"))["promoted"]

    def state(self) -> dict:
        return {k: v for k, v in bagtools.tree(self.sb.work).items() if not k.endswith("/approve.txt")}

    def changed(self, before, after) -> list:
        return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))

    def test_an_item_id_approves_exactly_that_record(self):
        t, _ = self.applied()
        m1 = self.ident("elicited-memory", "m1")
        _, output = self.promote(t, m1)
        self.assertIn("promoted 1 approved item(s)", output)
        self.assertEqual(self.references(t), ["memories.md"])
        text = self.memories(t)
        self.assertIn("## m1", text)
        self.assertIn(MEMORY_TEXT, text)
        self.assertNotIn("## m2", text)
        self.assertNotIn(RISKY_TEXT, text)
        self.assertEqual([p["items"] for p in self.promoted(t)], [[m1]])

    def test_approving_by_id_and_by_name_select_the_same_record(self):
        by_id, by_name = self.applied()[0], self.applied()[0]
        self.promote(by_id, self.ident("decision", "d1"))
        self.promote(by_name, "d1")
        self.assertEqual((self.skill(by_id) / "references/decisions.md").read_bytes(),
                         (self.skill(by_name) / "references/decisions.md").read_bytes())
        self.assertEqual(self.promoted(by_id)[0]["items"], self.promoted(by_name)[0]["items"])

    def test_a_record_name_that_is_another_records_item_id_resolves_to_the_id(self):
        m1, m2 = self.ident("elicited-memory", "m1"), self.ident("elicited-memory", "m2")
        path, fp = self.renamed(**{m2: m1})
        t, _ = self.applied(path, fp)
        self.promote(t, m1)
        self.assertEqual([p["items"] for p in self.promoted(t)], [[m1]])
        text = self.memories(t)
        self.assertIn(MEMORY_TEXT, text)
        self.assertNotIn(RISKY_TEXT, text)
        t2, _ = self.applied(path, fp)
        self.promote(t2, m2)
        self.assertEqual([p["items"] for p in self.promoted(t2)], [[m2]])
        self.assertIn(RISKY_TEXT, self.memories(t2))

    def test_a_name_shared_by_two_records_approves_neither_and_says_so(self):
        m1, m2, d1 = (self.ident(c, n) for c, n in (("elicited-memory", "m1"), ("elicited-memory", "m2"), ("decision", "d1")))
        for label, names in (("two memories", {m2: "m1"}), ("a memory and a decision", {d1: "m1"})):
            with self.subTest(shared_by=label):
                path, fp = self.renamed(**names)
                t, _ = self.applied(path, fp)
                before = self.state()
                _, output = self.promote(t, "m1", ok=False)
                self.assertIn("not approvable", output)
                self.assertIn("m1", output.split("not approvable", 1)[1])
                self.assertFalse(self.skill(t).exists())
                self.assertEqual(self.promoted(t), [])
                self.assertEqual(self.state(), before)
                self.promote(t, m1, m2, d1)
                self.assertEqual(self.promoted(t)[0]["items"], sorted([m1, m2, d1]))

    def test_a_shared_name_does_not_block_the_unique_names_in_the_same_file(self):
        m2 = self.ident("elicited-memory", "m2")
        path, fp = self.renamed(**{m2: "m1"})
        t, _ = self.applied(path, fp)
        self.promote(t, "m1", "d1", ok=False)
        self.assertFalse(self.skill(t).exists())
        self.promote(t, "d1")
        self.assertEqual(self.references(t), ["decisions.md"])

    def test_a_probe_is_refused_with_the_scripts_message(self):
        t, plan = self.applied()
        probe = self.ident("probe", "p1")
        op = next(o for o in t.ops(plan) if o["item"] == probe)
        self.assertEqual((op["op"], op["reason"]), ("quarantine", PROBE_REASON))
        for label, lines in (("by name", ["p1"]), ("by id", [probe]), ("beside a valid item", ["m1", probe])):
            with self.subTest(approved=label):
                before = self.state()
                code, output = self.promote(t, *lines, ok=False)
                self.assertEqual(code, 1)
                self.assertIn("migrator: " + PROBE_MESSAGE + ": " + probe, output)
                self.assertFalse(self.skill(t).exists())
                self.assertEqual(self.state(), before)
        self.assertEqual(self.promoted(t), [])

    def test_only_the_new_skill_and_the_receipt_change(self):
        t, _ = self.applied()
        before = self.state()
        self.promote(t, "m1", "d1", "handoff", "proj")
        changed = [self.sb.work / rel for rel in self.changed(before, self.state())]
        self.assertTrue(changed)
        self.assertEqual([p for p in changed if not t.inside(p, (t.home, t.staging))], [])
        self.assertEqual([p for p in changed if t.inside(p, (t.home,)) and not t.inside(p, (self.skill(t),))], [])
        self.assertEqual([p.name for p in changed if t.inside(p, (t.staging,))], ["receipt.json"])
        self.assertEqual(sorted(p.name for p in changed if t.inside(p, (t.home,))),
                         ["SKILL.md", "decisions.md", "digest-handoff.md", "instructions-proj.md", "memories.md"])

    def test_refused_approvals_change_nothing_at_all(self):
        t, _ = self.applied()
        before = self.state()
        for lines in (["zzz"], ["m1", "zzz"], [], ["# only a comment"], ["p1"]):
            with self.subTest(lines=lines):
                self.promote(t, *lines, ok=False)
                self.assertEqual(self.state(), before)

    def test_rollback_removes_what_promote_wrote_and_nothing_else(self):
        t, _ = self.applied()
        self.promote(t, "m1")
        t.run_receipt("rollback", "--confirm")
        self.assertFalse(self.skill(t).exists())
        self.assertEqual(bagtools.tree(t.home), {})


if __name__ == "__main__":
    unittest.main()
