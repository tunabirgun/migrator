"""Ledger validation (check_ledger, verify_bag) on a packed fixture bundle and on targeted mutations of it."""
import copy
import hashlib
import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

import helpers

m = helpers.load_module()


def read_members(path):
    with zipfile.ZipFile(str(path)) as archive:
        top = archive.namelist()[0].split("/")[0]
        return top, {name.split("/", 1)[1]: archive.read(name) for name in archive.namelist() if not name.endswith("/")}


def rehash(members):
    """Recompute both payload manifests and both tag manifests, as an attacker who edited the bag would."""
    objects = sorted(n for n in members if n.startswith("data/objects/"))
    for index, algorithm in enumerate(m.ALGORITHMS):
        members["manifest-%s.txt" % algorithm] = "".join(
            "%s  %s\n" % (m.hash_bytes(members[n])[index], n) for n in objects).encode("ascii")
    tags = sorted(n for n in members if not n.startswith("data/") and not n.startswith("tagmanifest-"))
    for index, algorithm in enumerate(m.ALGORITHMS):
        members["tagmanifest-%s.txt" % algorithm] = "".join(
            "%s  %s\n" % (m.hash_bytes(members[n])[index], n) for n in tags).encode("ascii")


def write_zip(path, top, members):
    with zipfile.ZipFile(str(path), "w", zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(members):
            archive.writestr("%s/%s" % (top, name), members[name])
    return path


class LedgerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.bundle = cls.sb.pack("led")
        cls.paths = {kind: cls.bundle[kind][0] for kind in cls.bundle}
        cls.prints = {kind: cls.bundle[kind][1] for kind in cls.bundle}
        cls.ledgers, cls.objects = {}, {}
        for kind, path in cls.paths.items():
            bag = m.Bag(str(path))
            cls.ledgers[kind] = m.verify_bag(bag)["ledger"]
            cls.objects[kind] = {n[len("data/objects/"):] for n in bag.sizes if n.startswith("data/")}
        cls.work = Path(tempfile.mkdtemp(prefix="migrator-test-")).resolve()

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()
        shutil.rmtree(str(cls.work), ignore_errors=True)

    def check(self, mutate=None, kind="core", kind_objects=True):
        ledger = copy.deepcopy(self.ledgers[kind])
        if mutate:
            mutate(ledger)
        return m.check_ledger(ledger, self.objects[kind], kind_objects)

    def first(self, ledger, **match):
        for item in ledger["items"]:
            if all(item.get(k) == v for k, v in match.items()):
                return item
        raise AssertionError("no item matches %r" % (match,))

    def assertRejected(self, mutate, fragment, kind="core"):
        errors = self.check(mutate, kind)
        self.assertTrue(any(fragment in e for e in errors), "expected %r in %r" % (fragment, errors))


class Accepts(LedgerCase):
    def test_fresh_ledgers_are_accepted(self):
        for kind in ("core", "sessions"):
            self.assertEqual(self.check(kind=kind), [], kind)

    def test_fixture_covers_the_interesting_items(self):
        ledger = self.ledgers["core"]
        dispositions = {i["disposition"] for i in ledger["items"]}
        self.assertEqual(dispositions, {"verbatim", "transformed", "elicited", "excluded", "non-transferable"})
        self.assertTrue(ledger["redactions"])
        self.assertTrue(any("redacted" in i["flags"] for i in ledger["items"]))
        self.assertTrue(any(i.get("group") for i in ledger["items"]))
        self.assertEqual(ledger["summary"]["items"], len(ledger["items"]))
        self.assertEqual(self.ledgers["sessions"]["kind"], "sessions")
        self.assertEqual(ledger["companion"], {"kind": "sessions", "fingerprint": self.prints["sessions"]})

    def test_objects_are_not_required_when_kind_objects_is_false(self):
        ledger = copy.deepcopy(self.ledgers["core"])
        self.assertEqual(m.check_ledger(ledger, set(), kind_objects=False), [])
        self.assertTrue(m.check_ledger(ledger, set()))

    def test_sessions_ledger_does_not_need_core_payloads(self):
        ledger = self.ledgers["sessions"]
        core_payloads = {i["sha256"] for i in ledger["items"] if i.get("payload") and i["bundle"] == "core"}
        self.assertTrue(core_payloads)
        self.assertFalse(core_payloads & self.objects["sessions"])

    def test_transformed_items_may_carry_class_b(self):
        self.assertEqual(self.first(self.ledgers["core"], disposition="transformed", kind="field")["class"], "B")

    def test_dispositions_map_to_classes(self):
        self.assertEqual({d: m.DISPOSITIONS[d] for d in ("verbatim", "transformed", "elicited", "non-transferable")},
                         {"verbatim": "A", "transformed": "B", "elicited": "C", "non-transferable": "D"})
        for disposition in ("merged-into", "vendor-imported", "excluded", "unrecognized"):
            self.assertIsNone(m.DISPOSITIONS[disposition])


class TopLevel(LedgerCase):
    def test_not_a_ledger(self):
        for bad in (None, [], "x", {}, {"format": "other"}):
            self.assertEqual(m.check_ledger(bad, set()), ["bundle.json is not a migrator-bundle ledger"], repr(bad))

    def test_format_version(self):
        for value in (None, "abc", "1", "1.0.1", "", 3):
            with self.subTest(value=value):
                errors = self.check(lambda l, v=value: l.update(format_version=v))
                self.assertEqual(errors, ["bundle.json has no usable format_version"])
        for value in ("2.0", "0.9", "1.1", "1.9"):
            with self.subTest(value=value):
                errors = self.check(lambda l, v=value: l.update(format_version=v))
                self.assertEqual(len(errors), 1)
                self.assertIn("the bundle uses format " + value, errors[0])
                self.assertIn("Load the matching release", errors[0])

    def test_missing_or_mistyped_fields(self):
        types = {"kind": 5, "name": None, "created": 1, "tool": [], "source": "x", "items": {}, "redactions": {}, "accepted_findings": None,
                 "summary": []}
        for field, wrong in types.items():
            with self.subTest(field=field, case="missing"):
                errors = self.check(lambda l, f=field: l.pop(f))
                self.assertIn("bundle.json: field %r is missing or has the wrong type" % field, errors)
            with self.subTest(field=field, case="wrong type"):
                errors = self.check(lambda l, f=field, w=wrong: l.update({f: w}))
                self.assertIn("bundle.json: field %r is missing or has the wrong type" % field, errors)

    def test_kind(self):
        self.assertRejected(lambda l: l.update(kind="other"), "kind must be core or sessions")

    def test_source_roots_and_formats(self):
        self.assertRejected(lambda l: l["source"].update(roots="x"), "source.roots or source.formats is malformed")
        self.assertRejected(lambda l: l["source"].update(roots=[{"path": "no id"}]), "source.roots or source.formats is malformed")
        self.assertRejected(lambda l: l["source"].update(roots=["text"]), "source.roots or source.formats is malformed")
        self.assertRejected(lambda l: l["source"].update(formats={"agent": 5}), "source.roots or source.formats is malformed")
        self.assertRejected(lambda l: l["source"].update(formats=[]), "source.roots or source.formats is malformed")

    def test_source_without_roots_or_formats_is_tolerated(self):
        def mutate(ledger):
            ledger["source"].pop("roots", None)
            ledger["source"].pop("formats", None)
        self.assertEqual(self.check(mutate), [])


class Items(LedgerCase):
    def test_item_ids(self):
        for bad in (None, 5, "", "has space", "x" * 33, "a/b"):
            with self.subTest(id=bad):
                self.assertRejected(lambda l, b=bad: l["items"][0].update(id=b), "missing, malformed or repeated id")
        self.assertRejected(lambda l: l["items"][0].pop("id"), "missing, malformed or repeated id")
        self.assertRejected(lambda l: l["items"][1].update(id=l["items"][0]["id"]), "missing, malformed or repeated id")
        self.assertRejected(lambda l: l["items"].append("not an item"), "missing, malformed or repeated id")

    def test_unhashable_item_ids_are_reported_not_raised(self):
        for bad in (["i"], {"a": 1}):
            with self.subTest(id=bad):
                self.assertRejected(lambda l, b=bad: l["items"][0].update(id=b), "missing, malformed or repeated id")

    def test_dispositions(self):
        for bad in ("vanished", None, "", 7, "Verbatim"):
            with self.subTest(disposition=bad):
                self.assertRejected(lambda l, b=bad: l["items"][3].update(disposition=b), "is not allowed in a sealed bundle")

    def test_unrecognized_is_not_allowed_in_a_sealed_bundle(self):
        def mutate(ledger):
            item = self.first(ledger, disposition="excluded")
            item["disposition"] = "unrecognized"
        self.assertRejected(mutate, "disposition 'unrecognized' is not allowed in a sealed bundle")

    def test_class_must_match_the_disposition(self):
        def verbatim_b(ledger):
            self.first(ledger, disposition="verbatim")["class"] = "B"
        def excluded_a(ledger):
            self.first(ledger, disposition="excluded")["class"] = "A"
        def elicited_none(ledger):
            self.first(ledger, disposition="elicited").pop("class")
        def transformed_a(ledger):
            self.first(ledger, disposition="transformed")["class"] = "A"
        for mutate in (verbatim_b, excluded_a, elicited_none, transformed_a):
            with self.subTest(mutate=mutate.__name__):
                self.assertRejected(mutate, "class does not match its disposition")

    def test_required_text_fields(self):
        for field in ("origin", "category", "kind"):
            for bad in ("missing", "", 5, None):
                with self.subTest(field=field, bad=bad):
                    def mutate(ledger, f=field, b=bad):
                        if b == "missing":
                            ledger["items"][0].pop(f)
                        else:
                            ledger["items"][0][f] = b
                    self.assertRejected(mutate, "field %r is missing" % field)

    def test_optional_fields_must_be_text(self):
        for field in ("pointer", "name", "group", "role", "project", "project_key", "rel", "reason", "action", "imported_by"):
            with self.subTest(field=field):
                self.assertRejected(lambda l, f=field: l["items"][0].update({f: 5}), "field %r must be text" % field)
        self.assertRejected(lambda l: l["items"][0].update(name=["a"]), "field 'name' must be text")

    def test_rel_must_be_the_tail_of_origin(self):
        def mutate(ledger, rel):
            self.first(ledger, origin="commands/review.md")["rel"] = rel
        for rel in ("other.md", "ommands/review.md", "x/review.md"):
            with self.subTest(rel=rel):
                self.assertRejected(lambda l, r=rel: mutate(l, r), "rel is not the tail of its origin")
        for rel in ("commands/review.md", "review.md"):
            with self.subTest(rel=rel, accepted=True):
                self.assertEqual(self.check(lambda l, r=rel: mutate(l, r)), [])

    def test_rel_tail_must_start_at_a_path_boundary(self):
        def mutate(ledger):
            item = self.first(ledger, origin="rules/style.md")
            item["rel"] = "yle.md"
        self.assertRejected(mutate, "rel is not the tail of its origin")

    def test_skill_group_and_rel_must_add_up(self):
        def wrong_group(ledger):
            self.first(ledger, origin="skills/notes/references/how.md")["group"] = "skills/other"
        def wrong_rel(ledger):
            item = self.first(ledger, origin="skills/notes/references/how.md")
            item["rel"] = "how.md"
        for mutate in (wrong_group, wrong_rel):
            with self.subTest(mutate=mutate.__name__):
                self.assertRejected(mutate, "group and rel do not add up to its origin")

    def test_bundle_and_flags(self):
        self.assertRejected(lambda l: l["items"][0].update(bundle="both"), "bundle or flags field is malformed")
        self.assertRejected(lambda l: l["items"][0].pop("bundle"), "bundle or flags field is malformed")
        self.assertRejected(lambda l: l["items"][0].update(flags="redacted"), "bundle or flags field is malformed")
        self.assertRejected(lambda l: l["items"][0].pop("flags"), "bundle or flags field is malformed")

    def test_excluded_and_non_transferable_items_need_a_reason(self):
        for disposition in ("excluded", "non-transferable"):
            for bad in ("", None, "missing"):
                with self.subTest(disposition=disposition, bad=bad):
                    def mutate(ledger, d=disposition, b=bad):
                        item = self.first(ledger, disposition=d)
                        item.pop("reason", None) if b == "missing" else item.update(reason=b)
                    self.assertRejected(mutate, "a %s item needs a reason" % disposition)

    def test_verbatim_and_elicited_items_need_a_payload(self):
        for disposition in ("verbatim", "elicited"):
            with self.subTest(disposition=disposition):
                def mutate(ledger, d=disposition):
                    item = self.first(ledger, disposition=d)
                    for field in ("payload", "sha256", "size"):
                        item.pop(field)
                self.assertRejected(mutate, "a %s item needs a payload" % disposition)

    def test_payload_reference_shape(self):
        target = dict(disposition="verbatim", origin="rules/style.md")
        cases = {
            "payload differs from sha256": lambda i: i.update(payload="data/objects/" + "0" * 64),
            "sha256 not text": lambda i: i.update(sha256=5),
            "size not an integer": lambda i: i.update(size="15"),
            "size missing": lambda i: i.pop("size"),
            "short hash": lambda i: i.update(sha256="abc", payload="data/objects/abc"),
            "uppercase hash": lambda i: i.update(sha256=i["sha256"].upper(), payload="data/objects/" + i["sha256"].upper()),
            "path traversal": lambda i: i.update(payload="data/objects/../" + i["sha256"]),
            "plain name": lambda i: i.update(payload=i["sha256"]),
        }
        for label, edit in cases.items():
            with self.subTest(case=label):
                self.assertRejected(lambda l, e=edit: e(self.first(l, **target)), "payload reference is malformed")

    def test_payload_missing_from_the_bag(self):
        def mutate(ledger):
            item = self.first(ledger, origin="rules/style.md")
            item["sha256"] = "1" * 64
            item["payload"] = "data/objects/" + "1" * 64
        self.assertRejected(mutate, "its payload is not in the bag")
        ledger = copy.deepcopy(self.ledgers["core"])
        mutate(ledger)
        self.assertFalse(any("not in the bag" in e for e in m.check_ledger(ledger, self.objects["core"], kind_objects=False)))

    def test_object_without_an_item_is_reported(self):
        errors = m.check_ledger(copy.deepcopy(self.ledgers["core"]), self.objects["core"] | {"f" * 64})
        self.assertIn("payload %s is not referenced by any item" % ("f" * 64), errors)

    def test_item_moved_to_the_other_bundle_leaves_its_object_orphaned(self):
        def mutate(ledger):
            self.first(ledger, origin="rules/style.md")["bundle"] = "sessions"
        self.assertRejected(mutate, "is not referenced by any item")


class SummaryAndRedactions(LedgerCase):
    def test_summary_must_match(self):
        self.assertRejected(lambda l: l["summary"].update(items=l["summary"]["items"] + 1), "summary does not match the items")
        self.assertRejected(lambda l: l["summary"].update(by_disposition={}), "summary does not match the items")
        self.assertRejected(lambda l: l["summary"]["by_disposition"].update(verbatim=0), "summary does not match the items")
        self.assertRejected(lambda l: l["summary"].pop("items"), "summary does not match the items")

    def test_dropping_an_item_breaks_the_summary_and_orphans_its_payload(self):
        def mutate(ledger):
            ledger["items"].remove(self.first(ledger, origin="rules/style.md"))
        errors = self.check(mutate)
        self.assertTrue(any("summary does not match" in e for e in errors))
        self.assertTrue(any("is not referenced by any item" in e for e in errors))

    def test_redaction_rows(self):
        row = {"item": "i00003", "origin": ".claude.json", "pointer": "/x", "kind": "env-value", "action": "supply"}
        bad_rows = [{"origin": "a", "pointer": "/x", "kind": "k"}, dict(row, item="i99999"), dict(row, origin=5), dict(row, pointer=None),
                    dict(row, kind=["x"]), "text", None, {k: v for k, v in row.items() if k != "kind"}]
        for bad in bad_rows:
            with self.subTest(row=bad):
                self.assertRejected(lambda l, b=bad: l["redactions"].append(b), "a redaction row is malformed or refers to an unknown item")

    def test_redaction_flag_and_rows_must_agree(self):
        def drop_all_rows_of_item(ledger):
            ledger["redactions"] = [r for r in ledger["redactions"] if r["item"] != "i00003"]
        def drop_flag(ledger):
            self.first(ledger, id="i00003")["flags"].remove("redacted")
        def invent_flag(ledger):
            self.first(ledger, origin="rules/style.md")["flags"].append("redacted")
        for mutate in (drop_all_rows_of_item, drop_flag, invent_flag):
            with self.subTest(mutate=mutate.__name__):
                self.assertRejected(mutate, "redaction flag and redaction rows disagree")

    def test_removing_one_of_several_rows_is_not_a_ledger_error(self):
        rows = [r for r in self.ledgers["core"]["redactions"] if r["item"] == "i00003"]
        self.assertGreater(len(rows), 1)
        def mutate(ledger):
            ledger["redactions"].remove(next(r for r in ledger["redactions"] if r["item"] == "i00003"))
        self.assertEqual(self.check(mutate), [])


class VerifyBag(LedgerCase):
    def rewritten(self, name, edit, recompute=False, kind="core"):
        top, members = read_members(self.paths[kind])
        edit(members)
        if recompute:
            rehash(members)
        return write_zip(self.work / (name + ".zip"), top, members)

    def verify(self, path):
        return m.verify_bag(m.Bag(str(path)))

    def test_fresh_bags_verify_and_the_fingerprint_matches(self):
        for kind, path in self.paths.items():
            result = self.verify(path)
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["junk"], [])
            self.assertEqual(result["fingerprint"], self.prints[kind])
            self.assertIsNotNone(result["ledger"])

    def test_rewriting_without_changes_keeps_the_bytes_and_fingerprint(self):
        path = self.rewritten("same", lambda members: None)
        result = self.verify(path)
        self.assertEqual((result["errors"], result["fingerprint"]), ([], self.prints["core"]))

    def test_deleted_payload_file_fails(self):
        def edit(members):
            del members[next(n for n in sorted(members) if n.startswith("data/objects/"))]
        errors = self.verify(self.rewritten("deleted", edit))["errors"]
        self.assertTrue(any("list different files" in e for e in errors), errors)

    def test_deleted_payload_with_recomputed_manifests_still_fails_on_the_ledger(self):
        def edit(members):
            del members[next(n for n in sorted(members) if n.startswith("data/objects/"))]
        errors = self.verify(self.rewritten("deleted2", edit, recompute=True))["errors"]
        self.assertTrue(any("its payload is not in the bag" in e for e in errors), errors)

    def test_altered_byte_fails(self):
        def edit(members):
            name = next(n for n in sorted(members) if n.startswith("data/objects/"))
            data = bytearray(members[name])
            data[0] ^= 0x01
            members[name] = bytes(data)
        errors = self.verify(self.rewritten("flipped", edit))["errors"]
        self.assertTrue(any("does not match its name or the manifests" in e for e in errors), errors)

    def test_altered_tag_file_fails(self):
        def edit(members):
            members["COVERAGE.md"] += b"extra\n"
        errors = self.verify(self.rewritten("tag", edit))["errors"]
        self.assertIn("COVERAGE.md does not match tagmanifest-sha256.txt", errors)
        self.assertIn("COVERAGE.md does not match tagmanifest-sha512.txt", errors)

    def test_altered_tag_file_changes_nothing_but_the_error_when_manifests_follow(self):
        def edit(members):
            members["COVERAGE.md"] += b"extra\n"
        result = self.verify(self.rewritten("tag2", edit, recompute=True))
        self.assertEqual(result["errors"], [])
        self.assertNotEqual(result["fingerprint"], self.prints["core"])

    def test_removed_ledger_row_fails(self):
        def edit(members):
            ledger = json.loads(members["bundle.json"])
            ledger["items"].remove(next(i for i in ledger["items"] if i["origin"] == "rules/style.md"))
            members["bundle.json"] = m.dump_json(ledger)
        errors = self.verify(self.rewritten("row", edit))["errors"]
        self.assertIn("bundle.json does not match tagmanifest-sha256.txt", errors)
        errors = self.verify(self.rewritten("row2", edit, recompute=True))["errors"]
        self.assertTrue(any("is not referenced by any item" in e for e in errors), errors)
        self.assertTrue(any("summary does not match" in e for e in errors), errors)

    def test_removed_redaction_row_fails(self):
        def edit(members):
            ledger = json.loads(members["bundle.json"])
            ledger["redactions"] = [r for r in ledger["redactions"] if r["item"] != "i00027"]
            members["bundle.json"] = m.dump_json(ledger)
        errors = self.verify(self.rewritten("red", edit))["errors"]
        self.assertIn("bundle.json does not match tagmanifest-sha256.txt", errors)
        errors = self.verify(self.rewritten("red2", edit, recompute=True))["errors"]
        self.assertTrue(any("redaction flag and redaction rows disagree" in e for e in errors), errors)

    def test_redaction_marks_in_a_payload_without_flag_or_rows_fail_verification(self):
        def edit(members):
            ledger = json.loads(members["bundle.json"])
            item = next(i for i in ledger["items"] if i["id"] == "i00027")
            item["flags"].remove("redacted")
            ledger["redactions"] = [r for r in ledger["redactions"] if r["item"] != "i00027"]
            members["bundle.json"] = m.dump_json(ledger)
        result = self.verify(self.rewritten("red3", edit, recompute=True))
        self.assertNotEqual(result["errors"], [], "the payload still holds redaction marks that no row accounts for")

    def test_redaction_marks_and_rows_must_be_equal_in_number(self):
        marks = self.ledgers["core"]["redactions"]
        count = sum(1 for r in marks if r["item"] == "i00027")
        def edit(members):
            ledger = json.loads(members["bundle.json"])
            ledger["redactions"].append({"item": "i00027", "origin": "settings.json", "pointer": "/env/X", "kind": "env-value"})
            members["bundle.json"] = m.dump_json(ledger)
        errors = self.verify(self.rewritten("red4", edit, recompute=True))["errors"]
        self.assertIn("item i00027: %d redaction marks but %d redaction rows" % (count, count + 1), errors)

    def test_missing_manifest_and_tag_files(self):
        for name in ("manifest-sha512.txt", "tagmanifest-sha256.txt", "bundle.json", "COVERAGE.md", "bagit.txt"):
            with self.subTest(name=name):
                result = self.verify(self.rewritten("missing-" + name.replace(".", "-"), lambda members, n=name: members.pop(n)))
                self.assertEqual(len(result["errors"]), 1)
                self.assertIn("missing from the bag: " + name, result["errors"][0])
                self.assertIsNone(result["ledger"])

    def test_wrong_bagit_declaration(self):
        def edit(members):
            members["bagit.txt"] = b"BagIt-Version: 0.97\nTag-File-Character-Encoding: UTF-8\n"
        errors = self.verify(self.rewritten("bagit", edit, recompute=True))["errors"]
        self.assertEqual(errors, ["bagit.txt does not declare BagIt 1.0 with UTF-8 tag files"])

    def test_bagit_declaration_may_use_crlf(self):
        def edit(members):
            members["bagit.txt"] = m.BAGIT_TXT.replace(b"\n", b"\r\n")
        self.assertEqual(self.verify(self.rewritten("crlf", edit, recompute=True))["errors"], [])

    def test_invalid_ledger_json(self):
        def edit(members):
            members["bundle.json"] = b"{not json"
        errors = self.verify(self.rewritten("badjson", edit, recompute=True))["errors"]
        self.assertTrue(any("bundle.json is not valid JSON" in e for e in errors), errors)

    def test_manifest_with_a_duplicate_or_malformed_line(self):
        def edit(members):
            members["manifest-sha256.txt"] += b"garbage line\n"
        errors = self.verify(self.rewritten("manifest", edit, recompute=False))["errors"]
        self.assertTrue(any("malformed line" in e for e in errors), errors)

    def test_junk_entries_are_ignored_and_reported(self):
        def edit(members):
            members["__MACOSX/._bundle.json"] = b"junk"
            members[".DS_Store"] = b"junk"
            members["data/Thumbs.db"] = b"junk"
        path = self.rewritten("junk", edit)
        result = self.verify(path)
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["junk"]), 3)
        _, out = self.sb.run("verify", path, "--fingerprint", self.prints["core"])
        self.assertIn("ignored (not part of the bag)", out)
        self.assertIn("valid bag", out)

    def test_unexpected_entry_is_refused(self):
        path = self.rewritten("extra", lambda members: members.update({"notes.txt": b"x"}))
        with self.assertRaises(m.Fail):
            m.Bag(str(path))

    def test_directory_form(self):
        top, members = read_members(self.paths["core"])
        folder = self.work / "dirform" / "led-core"
        for name, data in members.items():
            helpers.put(folder / name, data)
        result = self.verify(folder)
        self.assertEqual((result["errors"], result["fingerprint"]), ([], self.prints["core"]))
        helpers.put(folder / "stray.txt", "x")
        with self.assertRaises(m.Fail):
            m.Bag(str(folder))

    def test_reports_are_recomputable_from_the_ledger(self):
        top, members = read_members(self.paths["core"])
        coverage, redactions = m.render_reports(json.loads(members["bundle.json"]))
        self.assertEqual(members["COVERAGE.md"].decode("utf-8"), coverage)
        self.assertEqual(members["REDACTIONS.md"].decode("utf-8"), redactions)
        ledger = self.ledgers["core"]
        self.assertIn("Redacted values: %d" % len(ledger["redactions"]), coverage)
        self.assertEqual(sum(1 for line in redactions.splitlines() if line.startswith("| i")), len(ledger["redactions"]))
        for needed in ("# Coverage", "## Action needed on the target", ".credentials.json", "## Excluded", "## Flags", "## Limits"):
            self.assertIn(needed, coverage)
        self.assertTrue(coverage.endswith("\n") and not coverage.endswith("\n\n"))
        self.assertIn("No value, prefix or hash of a removed value is stored.", redactions)

    def test_reports_without_redactions_or_exclusions(self):
        ledger = copy.deepcopy(self.ledgers["core"])
        ledger["redactions"] = []
        ledger["items"] = [i for i in ledger["items"] if i["disposition"] == "verbatim"]
        coverage, redactions = m.render_reports(ledger)
        self.assertIn("## Excluded\n\nNone.", coverage)
        self.assertIn("## Action needed on the target\n\nNone.", coverage)
        self.assertTrue(redactions.rstrip("\n").endswith("None."))


class IntegrateSideGate(LedgerCase):
    """A bundle edited by someone who recomputes every manifest is internally consistent; the content gate still blocks it."""

    def tampered(self):
        top, members = read_members(self.paths["core"])
        ledger = json.loads(members["bundle.json"])
        item = next(i for i in ledger["items"] if i["origin"] == "rules/style.md")
        secret = helpers.fake_secret()
        data = ("Write plainly.\nkey " + secret + "\n").encode("utf-8")
        old = item["sha256"]
        new = hashlib.sha256(data).hexdigest()
        del members["data/objects/" + old]
        members["data/objects/" + new] = data
        item.update(sha256=new, payload="data/objects/" + new, size=len(data))
        members["bundle.json"] = m.dump_json(ledger)
        rehash(members)
        return write_zip(self.work / "tampered.zip", top, members), secret

    def test_consistent_bundle_verifies_but_the_gate_reports_the_secret(self):
        path, secret = self.tampered()
        bag = m.Bag(str(path))
        result = m.verify_bag(bag)
        self.assertEqual(result["errors"], [])
        gate = m.gate_bag(bag, result["ledger"])
        self.assertEqual([f["detector"] for f in gate["findings"]], ["github-token"])
        self.assertEqual(gate["findings"][0]["origin"], "rules/style.md")
        self.assertNotIn(secret, json.dumps(gate))

    def test_plan_and_chat_refuse_the_tampered_bundle(self):
        path, secret = self.tampered()
        fingerprint = m.Bag(str(path)).fingerprint()
        _, out = self.sb.run("plan", "--bundle", path, "--fingerprint", fingerprint, "--target", "claude-code",
                             "--staging", self.work / "stage", "--out", self.work / "plan.json", ok=False)
        self.assertIn("integration is blocked by 1 finding", out)
        self.assertNotIn(secret, out)
        self.assertFalse((self.work / "plan.json").exists())
        _, out = self.sb.run("chat", "--bundle", path, "--fingerprint", fingerprint, "--out", self.work / "notes.md", ok=False)
        self.assertIn("finding", out)
        self.assertFalse((self.work / "notes.md").exists())

    def test_the_original_fingerprint_does_not_accept_the_tampered_bundle(self):
        path, _ = self.tampered()
        code, out = self.sb.run("plan", "--bundle", path, "--fingerprint", self.prints["core"], "--target", "claude-code",
                                "--staging", self.work / "stage2", "--out", self.work / "plan2.json", ok=False)
        self.assertIn("fingerprint mismatch", out)


class OpenVerified(LedgerCase):
    def test_accepts_the_right_fingerprint_in_any_spelling(self):
        fp = self.prints["core"]
        for spelling in (fp, fp.upper(), fp.replace("-", ""), " " + fp + " "):
            bag, ledger, actual = m.open_verified(str(self.paths["core"]), spelling)
            self.assertEqual((actual, ledger["kind"]), (fp, "core"))

    def test_refuses_a_missing_or_wrong_fingerprint(self):
        with self.assertRaises(m.Fail) as ctx:
            m.open_verified(str(self.paths["core"]), "")
        self.assertIn("give --fingerprint", str(ctx.exception))
        with self.assertRaises(m.Fail) as ctx:
            m.open_verified(str(self.paths["core"]), self.prints["sessions"])
        self.assertIn("fingerprint mismatch", str(ctx.exception))

    def test_refuses_a_bundle_that_fails_verification(self):
        top, members = read_members(self.paths["core"])
        members["COVERAGE.md"] += b"x"
        path = write_zip(self.work / "bad.zip", top, members)
        fingerprint = m.Bag(str(path)).fingerprint()
        with self.assertRaises(m.Fail) as ctx:
            m.open_verified(str(path), fingerprint)
        self.assertIn("failed verification", str(ctx.exception))

    def test_verify_command(self):
        path, fp = self.paths["core"], self.prints["core"]
        _, out = self.sb.run("verify", path, "--fingerprint", fp)
        self.assertIn("valid bag: core part of led", out)
        self.assertIn("(matches)", out)
        _, out = self.sb.run("verify", path)
        self.assertIn("not compared", out)
        code, out = self.sb.run("verify", path, "--fingerprint", "0000-0000-0000-0000-0000", ok=False)
        self.assertIn("fingerprint mismatch", out)
        self.assertIn(fp, out)
        code, out = self.sb.run("verify", self.work / "does-not-exist.zip", ok=False)
        self.assertEqual(code, 1)
        self.assertIn("cannot open", out)

    def test_verify_command_on_a_corrupted_bundle_reports_each_problem(self):
        top, members = read_members(self.paths["core"])
        name = next(n for n in sorted(members) if n.startswith("data/objects/"))
        members[name] = members[name] + b"x"
        path = write_zip(self.work / "corrupt.zip", top, members)
        code, out = self.sb.run("verify", path, ok=False)
        self.assertIn("verification failed", out)
        self.assertIn("does not match its name or the manifests", out)


if __name__ == "__main__":
    unittest.main()
