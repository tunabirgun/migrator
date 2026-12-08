"""Hostile and damaged bundles: verification, the integrate-side gate, path attacks and archive attacks."""
import json
import re
import shutil
import unittest
import zipfile

import bagtools
import helpers

HEX = "ab" * 32
BAD_RELS = ["../../evil.md", "/abs/evil.md", "C:/evil.md", "C:evil.md", "//server/share/evil.md", "..\\evil.md", "CON.md", "nul",
            "style.md:stream", "style.md::$DATA", "trailing.", "x/../y.md", "a//b.md", "sp ace /x.md"]


class Attacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        packed = cls.sb.pack(name="atk")
        cls.core, cls.core_fp = packed["core"]
        cls.sessions, cls.sessions_fp = packed["sessions"]
        cls.bundle = bagtools.Bundle.read(cls.core)
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def forged(self, edit, source=None, reseal=True):
        """A copy of a bundle with edit applied. Returns (path, fingerprint)."""
        type(self).n += 1
        folder = self.sb.work / ("forged%d" % self.n)
        folder.mkdir()
        return bagtools.tamper(source or self.core, folder / "forged.zip", edit, reseal)

    def attack(self, edit, source=None, harness="claude-code", apply=True, extra=(), mapping=None, require_verify=True):
        """Plan (and apply) a forged bundle. Returns (exit code of plan, output, ops, new paths below the target)."""
        path, fp = self.forged(edit, source)
        if require_verify:
            self.sb.run("verify", path, "--fingerprint", fp)
        type(self).n += 1
        target = bagtools.Target(self.sb, harness, "victim%d" % self.n)
        before = bagtools.listing(self.sb.work)
        mapping = {k: (str(target.project) if v == "@proj" else v) for k, v in (mapping or {}).items()} or None
        plan, output = target.plan(path, fp, *extra, ok=None, mapping=mapping)
        code, ops = (0, target.ops(plan)) if plan.is_file() else (1, [])
        if code == 0 and apply:
            target.apply(plan)
        new = bagtools.listing(self.sb.work) - before
        base = target.base.relative_to(self.sb.work).as_posix()
        self.assertEqual(sorted(p for p in new if not (p == base or p.startswith(base + "/"))), [], "files created outside the target folder")
        self.assertEqual([p for p in new if not target.owns(self.sb.work / p)], [], "files created outside the target roots and staging")
        for op in ops:
            self.assertTrue(target.inside(op["dest"]), "planned destination outside the roots and staging: %s" % op["dest"])
        self.target = target
        return code, output, ops, sorted(p for p in new if p.startswith(base + "/"))

    def item_id(self, **match):
        return self.bundle.item(**match)["id"]

    def clones(self, base_id, variants, **kwargs):
        """Attack a bundle that carries one hostile copy of an item per variant. Returns {variant index: [ops]}."""
        holder = {}

        def edit(bundle):
            holder["ids"] = bundle.add_items(base_id, variants)

        code, output, ops, new = self.attack(edit, **kwargs)
        self.assertEqual(code, 0, output)
        return {n: [o for o in ops if o["item"] == ident] for n, ident in enumerate(holder["ids"])}

    def set_fields(self, item_id, **fields):
        def edit(bundle):
            def change(ledger):
                item = next(i for i in ledger["items"] if i["id"] == item_id)
                item.update(fields)
            bundle.edit_ledger(change)
        return edit

    def damaged(self, edit, reseal=False, ok=False):
        path, fp = self.forged(edit, reseal=reseal)
        return self.sb.run("verify", path, "--fingerprint", fp, ok=ok)

    def some_object(self):
        return "data/objects/" + self.bundle.item(origin="rules/style.md")["sha256"]

    # verification of damaged bundles

    def test_an_untouched_copy_verifies(self):
        _, out = self.sb.run("verify", self.core, "--fingerprint", self.core_fp, "--gate")
        self.assertIn("valid bag", out)
        self.assertIn("(matches)", out)

    def test_a_deleted_payload_member_fails(self):
        name = self.some_object()
        for reseal in (False, True):
            with self.subTest(reseal=reseal):
                _, out = self.damaged(lambda b: b.members.pop(name), reseal=reseal)
                self.assertIn("verification failed", out)

    def test_one_altered_byte_fails(self):
        name = self.some_object()

        def flip(bundle):
            data = bytearray(bundle.members[name])
            data[0] ^= 0x01
            bundle.members[name] = bytes(data)

        for reseal in (False, True):
            with self.subTest(reseal=reseal):
                _, out = self.damaged(flip, reseal=reseal)
                self.assertIn("does not match", out)

    def test_an_altered_tag_file_fails(self):
        _, out = self.damaged(lambda b: b.members.__setitem__("COVERAGE.md", b.members["COVERAGE.md"] + b"x"))
        self.assertIn("COVERAGE.md does not match", out)
        _, out = self.damaged(lambda b: b.members.__setitem__("bagit.txt", b"BagIt-Version: 0.97\n"), reseal=True)
        self.assertIn("bagit.txt", out)

    def test_a_removed_ledger_item_fails(self):
        def drop(ledger):
            ledger["items"].pop(next(i for i, x in enumerate(ledger["items"]) if x["origin"] == "rules/style.md"))

        for reseal in (False, True):
            with self.subTest(reseal=reseal):
                self.damaged(lambda b: b.edit_ledger(drop), reseal=reseal)

    def test_a_removed_redaction_row_fails(self):
        def drop(ledger):
            ledger["redactions"].pop()

        _, out = self.damaged(lambda b: b.edit_ledger(drop))
        self.assertIn("verification failed", out)
        _, out = self.damaged(lambda b: b.edit_ledger(drop), reseal=True)
        self.assertIn("redaction", out)

    def test_removing_every_redaction_row_of_an_item_and_its_flag_fails(self):
        item = next(i for i in self.bundle.ledger["items"] if "redacted" in i["flags"])

        def strip(ledger):
            ledger["redactions"] = [r for r in ledger["redactions"] if r["item"] != item["id"]]
            next(i for i in ledger["items"] if i["id"] == item["id"])["flags"].remove("redacted")

        self.damaged(lambda b: b.edit_ledger(strip), reseal=True)

    def test_an_added_unlisted_member_fails(self):
        for name in ("data/objects/" + HEX, "data/extra.txt"):
            for reseal in (False, True):
                with self.subTest(name=name, reseal=reseal):
                    self.damaged(lambda b: b.members.__setitem__(name, b"extra"), reseal=reseal)

    def test_a_wrong_fingerprint_fails(self):
        _, out = self.sb.run("verify", self.core, "--fingerprint", "0000-0000-0000-0000-0000", ok=False)
        self.assertIn("mismatch", out)
        _, out = self.sb.run("plan", "--bundle", self.core, "--fingerprint", "0000-0000-0000-0000-0000", "--target", "codex",
                             "--staging", self.sb.work / "wrong-fp-stage", "--out", self.sb.work / "wrong-fp.json", ok=False)
        self.assertIn("mismatch", out)
        self.assertFalse((self.sb.work / "wrong-fp.json").exists())
        _, out = self.sb.run("verify", self.core)
        self.assertIn("not compared", out)

    def test_an_edited_bundle_has_a_different_fingerprint(self):
        path, fp = self.forged(lambda b: b.edit_ledger(lambda ledger: ledger.update(name="renamed")))
        self.assertNotEqual(fp, self.core_fp)
        self.sb.run("verify", path, "--fingerprint", self.core_fp, ok=False)
        self.sb.run("verify", path, "--fingerprint", fp)

    def test_inconsistent_ledgers_fail_even_when_resealed(self):
        cases = {
            "unrecognized disposition": lambda ledger: ledger["items"][0].update(disposition="unrecognized"),
            "class mismatch": lambda ledger: ledger["items"][0].update(**{"class": "Z"}),
            "payload hash mismatch": lambda ledger: next(i for i in ledger["items"] if i.get("payload")).update(sha256="0" * 64),
            "bad summary": lambda ledger: ledger["summary"].update(items=1),
            "unknown format version": lambda ledger: ledger.update(format_version="9.0"),
        }
        for label, change in cases.items():
            with self.subTest(case=label):
                self.damaged(lambda b: b.edit_ledger(change), reseal=True)

    def test_item_ids_with_path_characters_are_refused(self):
        target = self.item_id(origin="rules/style.md")
        for bad in ("../../x", "a b", "x" * 33, ""):
            with self.subTest(id=bad):
                code, output, ops, new = self.attack(self.set_fields(target, id=bad), apply=False, require_verify=False)
                self.assertEqual((code, new), (1, []))
                self.assertIn("id", output)

    def test_a_repeated_item_id_is_refused(self):
        first, second = self.item_id(origin="rules/style.md"), self.item_id(origin="commands/review.md")

        def repeat(bundle):
            def change(ledger):
                next(i for i in ledger["items"] if i["id"] == second)["id"] = first
            bundle.edit_ledger(change)

        code, output, _, new = self.attack(repeat, apply=False, require_verify=False)
        self.assertEqual((code, new), (1, []))
        self.assertIn("repeated id", output)

    # the integrate-side gate on forged but internally consistent bundles

    def test_a_forged_payload_with_a_secret_is_blocked_at_plan(self):
        secret = helpers.fake_secret()
        item = self.item_id(origin="rules/style.md")
        code, output, _, new = self.attack(lambda b: b.set_payload(item, ("leaked: %s\n" % secret).encode("utf-8")))
        self.assertEqual((code, new), (1, []))
        self.assertIn("blocked", output)
        self.assertNotIn(secret, output)
        self.assertNotIn(secret[:8], output)

    def test_a_secret_in_a_forged_transcript_is_blocked(self):
        secret = helpers.fake_secret()
        item = bagtools.Bundle.read(self.sessions).item(origin="projects/-tmp-proj/abc.jsonl")["id"]
        code, output, _, new = self.attack(lambda b: b.set_payload(item, ('{"text": "%s"}\n' % secret).encode("utf-8")),
                                           source=self.sessions, extra=["--place-sessions"], apply=False)
        self.assertEqual((code, new), (1, []))
        self.assertIn("blocked", output)

    def test_a_forged_secret_passes_only_with_a_reviewed_acceptance(self):
        secret = helpers.fake_secret()
        item = self.item_id(origin="rules/style.md")
        path, fp = self.forged(lambda b: b.set_payload(item, ("leaked: %s\n" % secret).encode("utf-8")))
        target = bagtools.Target(self.sb, "claude-code", "accepted")
        _, output = target.plan(path, fp, ok=False)
        found = sorted(set(re.findall(r"([0-9a-f]{12}:[a-z0-9-]+:\d+)", output)))
        self.assertTrue(found)
        review = self.sb.work / "accepted-review.json"
        review.write_text(json.dumps({"findings": {f: "  " for f in found}}), encoding="utf-8")
        target.plan(path, fp, "--review", review, ok=False)
        review.write_text(json.dumps({"findings": {f: "reviewed by the user" for f in found}}), encoding="utf-8")
        target.plan(path, fp, "--review", review)

    def test_a_nested_archive_as_payload_is_blocked(self):
        item = self.item_id(origin="rules/style.md")
        inner = bagtools.write_zip(self.sb.work / "inner.zip", [("a.txt", b"hello")]).read_bytes()
        code, output, _, new = self.attack(lambda b: b.set_payload(item, inner), apply=False)
        self.assertEqual((code, new), (1, []))
        self.assertIn("unscannable-zip", output)

    def test_a_forged_invisible_character_payload_is_not_activated(self):
        item = self.item_id(origin="rules/style.md")
        code, output, ops, new = self.attack(lambda b: b.set_payload(item, ("Write plainly" + chr(0x202E) + "\n").encode("utf-8")))
        self.assertEqual(code, 0)
        self.assertEqual([o["op"] for o in ops if o["item"] == item], ["hold"])
        self.assertFalse(list(self.target.home.rglob("style.md")))

    def test_hostile_ledger_paths_never_leave_the_roots(self):
        base = self.item_id(origin="rules/style.md")
        found = self.clones(base, [dict(rel=bad, origin="rules/" + bad) for bad in BAD_RELS])
        for number, bad in enumerate(BAD_RELS):
            with self.subTest(rel=bad):
                self.assertEqual([o["op"] for o in found[number]], ["hold"])

    def test_a_control_character_in_ledger_text_fails_verification(self):
        base = self.item_id(origin="rules/style.md")
        forged = "first line\n## Forged heading"
        cases = {"a NUL in an origin": self.set_fields(base, rel="bad\x00name.md", origin="rules/bad\x00name.md"),
                 "a line feed in a reason": self.set_fields(base, reason=forged),
                 "a carriage return in a name": self.set_fields(base, name="a\rb"),
                 "a line separator in an origin": self.set_fields(base, rel="a" + chr(0x2028) + "b.md", origin="rules/a" + chr(0x2028) + "b.md"),
                 "the bundle name": lambda b: b.edit_ledger(lambda ledger: ledger.update(name=forged)),
                 "the source harness": lambda b: b.edit_ledger(lambda ledger: ledger["source"].update(harness=forged)),
                 "a warning": lambda b: b.edit_ledger(lambda ledger: ledger.update(warnings=[forged]))}
        for label, edit in cases.items():
            with self.subTest(case=label):
                _, out = self.damaged(edit, reseal=True)
                self.assertIn("holds a control character or is not valid Unicode", out)

    def test_an_import_item_keeps_its_path_only_where_no_rule_of_the_target_applies(self):
        held = ["skills/evil/SKILL.md", "settings.json", "commands/x.md", "CLAUDE.md", "agents/a.md", "rules/r.md",
                "plugins/p.md", "projects/-tmp-proj/memory/m.md", "docs/run.sh", "docs/data.json", "keybindings.json"]
        found = self.clones(self.item_id(origin="docs/extra.md"), [dict(origin=o) for o in held + ["docs/other.md", "notes/deep/more.txt"]])
        for number, origin in enumerate(held):
            with self.subTest(origin=origin):
                self.assertEqual([o["op"] for o in found[number]], ["hold"])
        self.assertEqual([[o["op"] for o in found[n]] for n in (len(held), len(held) + 1)], [["create"], ["create"]])

    def test_hostile_origins_of_an_import_item_are_held(self):
        origins = ["../../evil.md", "/abs/evil.md", "C:/evil.md", "docs/../../evil.md", "//server/share/evil.md", "NUL", "docs/x.md:s"]
        found = self.clones(self.item_id(origin="docs/extra.md"), [dict(origin=bad) for bad in origins])
        for number, bad in enumerate(origins):
            with self.subTest(origin=bad):
                self.assertEqual([o["op"] for o in found[number]], ["hold"])

    def test_hostile_skill_groups_and_rels_are_held(self):
        cases = [dict(group="skills/..", origin="skills/../references/how.md"),
                 dict(group="skills/Bad Name", origin="skills/Bad Name/references/how.md"),
                 dict(rel="../../evil.md", origin="skills/notes/../../evil.md"),
                 dict(rel="/abs/evil.md", origin="skills/notes//abs/evil.md"),
                 dict(rel="C:/evil.md", origin="skills/notes/C:/evil.md")]
        found = self.clones(self.item_id(origin="skills/notes/references/how.md"), cases)
        for number, fields in enumerate(cases):
            with self.subTest(fields=fields):
                self.assertEqual([o["op"] for o in found[number]], ["hold"])

    def test_hostile_session_paths_are_held(self):
        base = bagtools.Bundle.read(self.sessions).item(origin="projects/-tmp-proj/abc.jsonl")["id"]
        rels = ["../../evil.jsonl", "/abs/evil.jsonl", "C:/evil.jsonl", "x/../../evil.jsonl"]
        found = self.clones(base, [dict(rel=bad, origin="projects/-tmp-proj/" + bad) for bad in rels], source=self.sessions,
                            extra=["--place-sessions"], mapping={"-tmp-proj": "@proj"})
        for number, bad in enumerate(rels):
            with self.subTest(rel=bad):
                self.assertEqual([o["op"] for o in found[number]], ["hold"])

    def test_an_executable_whose_category_was_changed_is_never_placed_active(self):
        categories = ["rules", "command", "agent", "output-style", "workflow", "plan", "theme", "keybindings", "skill", "instructions",
                      "settings", "preferences", "memory", "other", "attachment"]
        variants = [dict(category=c, group=None) if c == "skill" else dict(category=c) for c in categories]
        found = self.clones(self.item_id(origin="skills/runner/scripts/run.sh"), variants)
        for number, category in enumerate(categories):
            with self.subTest(category=category):
                for op in found[number]:
                    self.assertFalse(op["op"] == "create" and op["dest"].endswith(".sh"), op)
        self.assertEqual([o["op"] for o in found[0]], ["stage"])
        self.assertFalse([p for p in bagtools.tree(self.target.home) if p.endswith(".sh")])
        self.assertFalse(list(self.target.project.rglob("*.sh")))

    def test_unknown_or_hostile_root_ids_in_the_ledger_are_held(self):
        roots = ["nowhere", "../..", "agents", "user/../x"]
        found = self.clones(self.item_id(origin="docs/extra.md"), [dict(root=r) for r in roots])
        for number, root in enumerate(roots):
            with self.subTest(root=root):
                self.assertEqual([o["op"] for o in found[number]], ["hold"])

    def test_an_empty_root_id_in_the_ledger_fails_verification(self):
        _, out = self.damaged(self.set_fields(self.item_id(origin="docs/extra.md"), root=""), reseal=True)
        self.assertIn("field 'root' is missing", out)

    def test_hostile_project_fields_do_not_bind_to_a_mapped_folder(self):
        base = self.item_id(origin="CLAUDE.md", project="project:1")
        found = self.clones(base, [dict(project="../../x", project_key="../../x"), dict(project=None, project_key="../..")],
                            mapping={"project:1": "@proj"})
        self.assertEqual([o["op"] for o in found[0]], ["hold"])
        self.assertTrue(all(self.target.inside(o["dest"]) for ops in found.values() for o in ops))

    def test_a_hostile_name_is_kept_inside_staging_and_promote_names_the_file_by_item_id(self):
        digest = self.item_id(category="digest")
        path, fp = self.forged(self.set_fields(digest, name="../../escape"))
        target = bagtools.Target(self.sb, "claude-code", "promote-victim")
        plan, _ = target.plan(path, fp)
        op = next(o for o in target.ops(plan) if o["item"] == digest)
        self.assertEqual(op["op"], "quarantine")
        self.assertTrue(target.inside(op["dest"], (target.staging,)))
        target.apply(plan)
        approve = target.base / "approve.txt"
        approve.write_text(digest + "\n", encoding="utf-8")
        before = bagtools.listing(self.sb.work)
        target.run_receipt("promote", "--approve", approve, "--confirm")
        new = bagtools.listing(self.sb.work) - before
        self.assertFalse([p for p in new if "escape" in p])
        skill = target.root("user") / "skills/migrated-context"
        self.assertTrue((skill / "references" / ("digest-%s.md" % digest)).is_file())
        self.assertFalse([p for p in skill.rglob("*.md") if "escape" in p.read_text(encoding="utf-8")])

    def test_a_malformed_hooks_or_mcp_payload_is_held_and_does_not_crash_plan(self):
        for category in ("hooks", "mcp"):
            with self.subTest(category=category):
                item = next(i["id"] for i in self.bundle.ledger["items"] if i["category"] == category and i["kind"] == "field" and "redacted" not in i["flags"])
                code, output, ops, new = self.attack(lambda b: b.set_payload(item, b"this is not json"), harness="codex", apply=False)
                self.assertNotIn("Traceback", output)
                self.assertEqual(code, 0, output)
                self.assertEqual([o["op"] for o in ops if o["item"] == item], ["hold"])

    # archive attacks

    def entries(self):
        top = self.bundle.top
        return [(top + "/" + rel, data) for rel, data in sorted(self.bundle.members.items())]

    def hostile(self, name, entries, compression=zipfile.ZIP_DEFLATED, plan=False):
        path = bagtools.write_zip(self.sb.work / (name + ".zip"), entries, compression)
        before = bagtools.listing(self.sb.work)
        _, out = self.sb.run("verify", path, ok=False)
        planned = ""
        if plan:
            _, planned = self.sb.run("plan", "--bundle", path, "--fingerprint", self.core_fp, "--target", "claude-code",
                                     "--staging", self.sb.work / (name + "-stage"), "--out", self.sb.work / (name + "-plan.json"), ok=False)
        self.assertEqual(bagtools.listing(self.sb.work) - before, set())
        return out, planned

    def test_a_compression_bomb_is_rejected(self):
        entries = self.entries() + [(self.bundle.top + "/data/objects/" + HEX, b"\x00" * (20 * 1024 * 1024))]
        out, planned = self.hostile("bomb", entries, plan=True)
        self.assertIn("expands by more than a factor", out)
        self.assertIn("expands by more than a factor", planned)

    def test_an_entry_flood_is_rejected(self):
        out, _ = self.hostile("flood", [("flood/x%d" % i, b"") for i in range(50001)], zipfile.ZIP_STORED)
        self.assertIn("more than 50000 entries", out)

    def test_nested_folders_and_a_second_top_level_folder_are_rejected(self):
        out, _ = self.hostile("nested", [("outer/" + name, data) for name, data in self.entries()])
        self.assertIn("unexpected entry", out)
        out, _ = self.hostile("twotops", self.entries() + [("other/data/objects/" + HEX, b"x")])
        self.assertIn("top-level", out)

    def test_names_that_differ_only_by_case_are_rejected(self):
        top = self.bundle.top
        for extra in ("BAGIT.TXT", "Bundle.json", "data/objects/" + HEX.upper(), "Data/objects/" + HEX):
            with self.subTest(name=extra):
                out, _ = self.hostile("case", self.entries() + [(top + "/" + extra, b"x")])
                self.assertIn("unexpected entry", out)

    def test_duplicate_member_names_are_rejected(self):
        top = self.bundle.top
        for name in ("bagit.txt", "data/objects/" + self.bundle.item(origin="rules/style.md")["sha256"]):
            with self.subTest(name=name):
                out, _ = self.hostile("dupe", self.entries() + [(top + "/" + name, b"second copy")])
                self.assertIn("duplicate entry", out)

    def test_member_names_with_traversal_or_absolute_paths_are_rejected(self):
        top = self.bundle.top
        names = [top + "/../evil.txt", "../evil.txt", "/evil.txt", top + "/data/../../evil.txt", top + "/C:/evil.txt",
                 top + "\\..\\evil.txt", top + "/data/objects/" + HEX + ":stream"]
        for name in names:
            with self.subTest(name=name):
                out, _ = self.hostile("travel", self.entries() + [(name, b"x")], plan=name == names[0])
                self.assertIn("migrator:", out)

    def test_a_symbolic_link_member_is_rejected(self):
        out, _ = self.hostile("symlink", self.entries() + [bagtools.symlink_member(self.bundle.top + "/data/objects/" + HEX, "/etc/passwd")])
        self.assertIn("symbolic link", out)

    def test_an_encrypted_member_is_rejected(self):
        name = self.bundle.top + "/data/objects/" + HEX
        path = bagtools.write_zip(self.sb.work / "encrypted.zip", self.entries() + [(name, b"x")])
        bagtools.flag_encrypted(path, name)
        _, out = self.sb.run("verify", path, ok=False)
        self.assertIn("encrypted", out)

    def test_a_file_that_is_not_a_zip_is_rejected(self):
        junk = self.sb.work / "junk.zip"
        junk.write_bytes(b"this is not an archive")
        _, out = self.sb.run("verify", junk, ok=False)
        self.assertIn("cannot open", out)
        _, out = self.sb.run("verify", self.sb.work / "absent.zip", ok=False)
        self.assertIn("cannot open", out)

    def test_a_directory_form_with_a_link_is_rejected(self):
        folder = self.sb.work / "unpacked"
        for rel, data in self.bundle.members.items():
            helpers.put(folder / self.bundle.top / rel, data)
        root = folder / self.bundle.top
        self.sb.run("verify", root, "--fingerprint", self.core_fp)
        outside = self.sb.work / "outside-dir"
        outside.mkdir()
        bagtools.make_link(root / "data" / "linked", outside)
        _, out = self.sb.run("verify", root, ok=False)
        self.assertIn("link", out)
        shutil.rmtree(str(folder), ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
