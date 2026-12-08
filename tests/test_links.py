"""Symbolic links and junctions in inventory and pack: listed, decided, read in place, followed on request, counted in folders."""
import json
import os
import re
import unittest
from pathlib import Path

import bagtools
import helpers

NOT_FOLLOWED = "symbolic link or junction; it is not followed"
IN_PLACE = "link to a path that this inventory reads in place"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def by_key(inventory):
    return {e["key"]: e for e in inventory["entries"]}


def same_path(a, b):
    return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))


class Base(unittest.TestCase):
    def setUp(self):
        self.sb = helpers.Sandbox()
        self.addCleanup(self.sb.close)
        self.n = 0
        self.rules = self.sb.home / ".claude/rules"
        helpers.put(self.sb.home / ".claude/CLAUDE.md", "# Home rules\n")
        helpers.put(self.rules / "plain.md", "Write plainly.\n")
        self.outside = self.sb.work / "outside"
        helpers.put(self.outside / "note.md", "outside note\n")
        helpers.put(self.outside / "sub/deep.md", "deep note\n")

    def inventory(self, *args, ok=True):
        self.n += 1
        inv, rev = self.sb.work / ("inv%d.json" % self.n), self.sb.work / ("rev%d.json" % self.n)
        _, out = self.sb.run("inventory", "--harness", "claude-code", *args, "--out", inv, "--review-template", rev, ok=ok)
        return out, inv, rev

    def decide(self, rev, decision="include", reason="test", only=None):
        chosen = load(rev)
        for key in chosen["entries"]:
            if only is None or key in only:
                chosen["entries"][key] = {"decision": decision, "reason": reason}
        Path(rev).write_text(json.dumps(chosen), encoding="utf-8")

    def pack(self, inv, rev, *extra, ok=True):
        out = self.sb.work / ("out%d" % self.n)
        code, output = self.sb.run("pack", "--inventory", inv, "--review", rev, "--out", out, "--name", "t", *extra, ok=ok)
        return output, out

    def ledger(self, out, kind="core"):
        return bagtools.Bundle.read(out / ("t-%s.zip" % kind)).ledger

    def payload(self, out, origin):
        bundle = bagtools.Bundle.read(out / "t-core.zip")
        return bundle.payload(bundle.item(origin=origin)["id"])


class UnrecognizedLinks(Base):
    def test_link_in_a_user_root_is_listed_as_unrecognized(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        out, inv, rev = self.inventory()
        entries = by_key(load(inv))
        link = entries["user:rules/out-link"]
        self.assertEqual((link["kind"], link["action"], link["category"]), ("link", "unrecognized", "unrecognized"))
        self.assertIn(NOT_FOLLOWED, link["reason"])
        self.assertIn("--follow-links", link["reason"])
        self.assertTrue(same_path(link["target"], self.outside))
        self.assertFalse([k for k in entries if k.startswith("user:rules/out-link/") or "note.md" in k])
        self.assertIsNone(load(rev)["entries"]["user:rules/out-link"]["decision"])

    def test_link_in_a_project_is_listed_as_unrecognized(self):
        project = self.sb.work / "proj"
        helpers.put(project / "CLAUDE.md", "# Project\n")
        helpers.put(project / "real/.claude/rules/inner.md", "Inner.\n")
        bagtools.make_link(project / ".claude", self.outside)
        _, inv, rev = self.inventory("--no-user", "--project", project)
        link = by_key(load(inv))["project:1:.claude"]
        self.assertEqual((link["kind"], link["action"], link["root"]), ("link", "unrecognized", "project:1"))
        self.assertTrue(same_path(link["target"], self.outside))
        self.assertIn("project:1:.claude", load(rev)["entries"])
        self.assertFalse([k for k in by_key(load(inv)) if "note.md" in k])
        output, out = self.pack(inv, rev, ok=False)
        self.assertIn("project:1:.claude", output)
        self.assertEqual(bagtools.listing(out), set())
        self.decide(rev, decision="exclude", reason="shared folder, not part of the project")
        _, out = self.pack(inv, rev)
        item = bagtools.Bundle.read(out / "t-core.zip").item(origin=".claude")
        self.assertEqual((item["kind"], item["disposition"], item["decided_by"]), ("link", "excluded", "user"))
        self.assertEqual(bagtools.members_with(out / "t-core.zip", [b"outside note"]), [])

    def test_link_inside_a_project_config_folder_is_listed_as_unrecognized(self):
        project = self.sb.work / "proj"
        helpers.put(project / ".claude/skills/local/SKILL.md", "---\nname: local\ndescription: Local.\n---\n")
        bagtools.make_link(project / ".claude/rules", self.outside)
        _, inv, rev = self.inventory("--no-user", "--project", project)
        self.assertEqual(by_key(load(inv))["project:1:.claude/rules"]["action"], "unrecognized")
        self.assertIn("project:1:.claude/rules", load(rev)["entries"])

    def test_link_inside_a_skill_folder_is_listed_as_unrecognized(self):
        helpers.put(self.sb.home / ".claude/skills/notes/SKILL.md", "---\nname: notes\ndescription: Notes.\n---\n")
        bagtools.make_link(self.sb.home / ".claude/skills/notes/shared", self.outside)
        _, inv, rev = self.inventory()
        entries = by_key(load(inv))
        self.assertEqual(entries["user:skills/notes/shared"]["kind"], "link")
        self.assertEqual(entries["user:skills/notes/SKILL.md"]["action"], "pack")
        self.assertEqual(list(load(rev)["entries"]), ["user:skills/notes/shared"])

    def test_pending_output_shows_where_the_link_points(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        out, _, _ = self.inventory()
        found = re.search(r"^  user:rules/out-link \(points to (.+?)\): " + re.escape(NOT_FOLLOWED), out, re.M)
        self.assertTrue(found, out)
        self.assertTrue(same_path(found.group(1), self.outside))
        self.assertIn("1 entries need a decision", out)

    def test_pack_is_blocked_until_the_link_is_decided(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        _, inv, rev = self.inventory()
        output, out = self.pack(inv, rev, ok=False)
        self.assertIn("no decision", output)
        self.assertIn("user:rules/out-link", output)
        self.assertEqual(bagtools.listing(out), set())
        self.decide(rev, decision="exclude", reason="a link to scratch data")
        _, out = self.pack(inv, rev)
        item = bagtools.Bundle.read(out / "t-core.zip").item(origin="rules/out-link")
        self.assertEqual((item["kind"], item["disposition"], item["decided_by"]), ("link", "excluded", "user"))
        self.assertEqual(item["reason"], "a link to scratch data")
        self.assertNotIn("payload", item)
        self.assertEqual(bagtools.members_with(out / "t-core.zip", [b"outside note", b"deep note"]), [])

    def test_a_link_exclusion_needs_a_reason(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        _, inv, rev = self.inventory()
        self.decide(rev, decision="exclude", reason="  ")
        output, out = self.pack(inv, rev, ok=False)
        self.assertIn("no decision", output)
        self.assertEqual(bagtools.listing(out), set())

    def test_including_a_link_fails_and_leaves_no_bundle(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        _, inv, rev = self.inventory()
        self.decide(rev, decision="include")
        output, out = self.pack(inv, rev, ok=False)
        self.assertIn("user:rules/out-link is a link", output)
        self.assertIn("exclude it with a reason", output)
        self.assertIn("--follow-links", output)
        self.assertEqual([n for n in bagtools.listing(out) if n.endswith(".zip")], [])

    def test_a_link_cannot_be_attached(self):
        bagtools.make_link(self.sb.work / "att-link", self.outside)
        _, out = self.sb.run("inventory", "--harness", "claude-code", "--no-user", "--attach", self.sb.work / "att-link",
                             "--out", self.sb.work / "x.json", ok=False)
        self.assertIn("--attach expects an existing file or folder", out)


class LinksReadInPlace(Base):
    def test_link_to_a_path_read_in_place_is_excluded_automatically(self):
        helpers.put(self.rules / "real/a.md", "Real rule.\n")
        bagtools.make_link(self.rules / "alias", self.rules / "real")
        out, inv, rev = self.inventory()
        link = by_key(load(inv))["user:rules/alias"]
        self.assertEqual((link["kind"], link["action"], link["category"]), ("link", "exclude", "link"))
        self.assertEqual(link["reason"], IN_PLACE)
        self.assertEqual(load(rev)["entries"], {})
        self.assertNotIn("need a decision", out)
        _, packed = self.pack(inv, rev)
        items = self.ledger(packed)["items"]
        alias = next(i for i in items if i["origin"] == "rules/alias")
        self.assertEqual((alias["disposition"], alias["reason"], alias["decided_by"]), ("excluded", IN_PLACE, "rule"))
        self.assertEqual([i["origin"] for i in items if i["origin"].endswith("a.md")], ["rules/real/a.md"])

    def test_link_back_to_the_root_is_excluded_automatically(self):
        bagtools.make_link(self.rules / "up", self.sb.home / ".claude")
        _, inv, rev = self.inventory()
        link = by_key(load(inv))["user:rules/up"]
        self.assertEqual((link["action"], link["reason"]), ("exclude", IN_PLACE))
        self.assertEqual(load(rev)["entries"], {})
        self.pack(inv, rev)

    def test_link_to_a_path_outside_that_is_not_read_stays_pending(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        _, inv, _ = self.inventory()
        self.assertEqual(by_key(load(inv))["user:rules/out-link"]["action"], "unrecognized")

    def test_link_to_a_folder_that_an_attachment_reads_is_excluded_automatically(self):
        bagtools.make_link(self.rules / "mirror", self.outside)
        _, inv, rev = self.inventory("--attach", "export=%s" % self.outside)
        self.assertEqual(by_key(load(inv))["user:rules/mirror"]["reason"], IN_PLACE)
        self.assertEqual(load(rev)["entries"], {})


class FollowLinks(Base):
    def test_follow_links_packs_the_content_the_link_points_to(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        _, inv, rev = self.inventory("--follow-links")
        entries = by_key(load(inv))
        self.assertNotIn("user:rules/out-link", entries)
        for key, category in (("user:rules/out-link/note.md", "rules"), ("user:rules/out-link/sub/deep.md", "rules")):
            self.assertEqual((entries[key]["action"], entries[key]["category"]), ("pack", category))
        self.assertEqual(load(rev)["entries"], {})
        _, out = self.pack(inv, rev)
        self.assertEqual(self.payload(out, "rules/out-link/note.md"), b"outside note\n")
        self.assertEqual(self.payload(out, "rules/out-link/sub/deep.md"), b"deep note\n")

    def test_following_a_link_warns_at_inventory_and_in_the_bundle(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        out, inv, rev = self.inventory("--follow-links")
        sentence = "the link user:rules/out-link was followed; what it points to is read as part of that folder"
        self.assertIn("warning: " + sentence, out)
        self.assertIn(sentence, load(inv)["warnings"])
        _, packed = self.pack(inv, rev)
        self.assertIn(sentence, self.ledger(packed)["warnings"])
        coverage = bagtools.Bundle.read(packed / "t-core.zip").members["COVERAGE.md"].decode("utf-8")
        self.assertIn(sentence, coverage)

    def test_without_the_option_the_same_link_is_not_followed(self):
        bagtools.make_link(self.rules / "out-link", self.outside)
        out, inv, _ = self.inventory()
        self.assertNotIn("was followed", out)
        self.assertEqual(load(inv)["warnings"], [])

    def test_follow_links_survives_a_link_to_the_folder_that_holds_it(self):
        bagtools.make_link(self.outside / "sub/back", self.outside)
        bagtools.make_link(self.rules / "out-link", self.outside)
        _, inv, rev = self.inventory("--follow-links")
        entries = by_key(load(inv))
        self.assertEqual((entries["user:rules/out-link/sub/back"]["action"], entries["user:rules/out-link/sub/back"]["reason"]),
                         ("exclude", IN_PLACE))
        self.assertEqual(sorted(k for k, e in entries.items() if k.startswith("user:rules/out-link/") and e["kind"] == "file"),
                         ["user:rules/out-link/note.md", "user:rules/out-link/sub/deep.md"])
        self.assertEqual(load(rev)["entries"], {})
        _, out = self.pack(inv, rev)
        origins = [i["origin"] for i in self.ledger(out)["items"] if i["disposition"] == "verbatim"]
        self.assertEqual(len(origins), len(set(origins)))

    def test_follow_links_survives_a_cycle_between_two_folders(self):
        other = self.sb.work / "other"
        helpers.put(other / "more.md", "more\n")
        bagtools.make_link(self.outside / "to-other", other)
        bagtools.make_link(other / "to-outside", self.outside)
        bagtools.make_link(self.rules / "out-link", self.outside)
        out, inv, rev = self.inventory("--follow-links")
        files = sorted(k for k, e in by_key(load(inv)).items() if e["kind"] == "file" and "/out-link/" in k)
        self.assertEqual(files, ["user:rules/out-link/note.md", "user:rules/out-link/sub/deep.md", "user:rules/out-link/to-other/more.md"])
        self.assertEqual(sum("was followed" in w for w in load(inv)["warnings"]), 2)
        self.assertEqual(load(rev)["entries"], {})
        self.pack(inv, rev)

    def test_two_links_to_one_folder_read_it_once(self):
        bagtools.make_link(self.rules / "first", self.outside)
        bagtools.make_link(self.rules / "second", self.outside)
        _, inv, rev = self.inventory("--follow-links")
        entries = by_key(load(inv))
        self.assertEqual([k for k in entries if k.endswith("/note.md")], ["user:rules/first/note.md"])
        self.assertEqual((entries["user:rules/second"]["action"], entries["user:rules/second"]["reason"]), ("exclude", IN_PLACE))
        self.assertEqual(self.pack(inv, rev)[1].name, "out%d" % self.n)

    def test_following_a_link_in_a_project_reads_it_as_part_of_the_project(self):
        project = self.sb.work / "proj"
        helpers.put(project / "CLAUDE.md", "# Project\n")
        helpers.put(self.outside / "rules/shared.md", "Shared rule.\n")
        bagtools.make_link(project / ".claude", self.outside)
        _, inv, rev = self.inventory("--no-user", "--project", project, "--follow-links")
        entry = by_key(load(inv))["project:1:.claude/rules/shared.md"]
        self.assertEqual((entry["action"], entry["category"], entry["project"]), ("pack", "rules", "project:1"))
        self.decide(rev)
        _, out = self.pack(inv, rev)
        self.assertEqual(self.payload(out, ".claude/rules/shared.md"), b"Shared rule.\n")


class LinksInsideFolders(Base):
    def plugins_with_links(self, count=2):
        helpers.put(self.sb.home / ".claude/plugins/cache/p.txt", "plugin file\n")
        for number in range(count):
            bagtools.make_link(self.sb.home / (".claude/plugins/link%d" % number), self.outside)

    def test_links_inside_a_tree_entry_are_counted_and_warned_about(self):
        self.plugins_with_links(2)
        out, inv, rev = self.inventory()
        tree = by_key(load(inv))["user:plugins"]
        self.assertEqual((tree["kind"], tree["files"], tree["links"]), ("tree", 1, 2))
        sentence = "user:plugins holds 2 link(s); they are not followed and what they point to is not packed"
        self.assertIn("warning: " + sentence, out)
        self.assertEqual(load(rev)["entries"], {})
        _, packed = self.pack(inv, rev)
        self.assertIn(sentence, self.ledger(packed)["warnings"])
        self.assertEqual(bagtools.members_with(packed / "t-core.zip", [b"outside note", b"deep note"]), [])

    def test_a_tree_without_links_carries_no_count_and_no_warning(self):
        helpers.put(self.sb.home / ".claude/plugins/cache/p.txt", "plugin file\n")
        out, inv, _ = self.inventory()
        self.assertNotIn("links", by_key(load(inv))["user:plugins"])
        self.assertNotIn("holds", out)

    def test_follow_links_does_not_expand_links_inside_a_tree_entry(self):
        self.plugins_with_links(1)
        out, inv, _ = self.inventory("--follow-links")
        entries = by_key(load(inv))
        self.assertEqual(entries["user:plugins"]["links"], 1)
        self.assertIn("user:plugins holds 1 link(s); they are not followed", out)
        self.assertFalse([k for k in entries if "note.md" in k])

    def test_links_inside_a_session_folder_are_counted_and_not_packed(self):
        session = self.sb.home / ".claude/projects/-tmp-proj/abc"
        helpers.put(session / "subagents/agent-1.jsonl", json.dumps({"message": {"role": "user", "content": "sub"}}) + "\n")
        bagtools.make_link(session / "shared", self.outside)
        out, inv, rev = self.inventory()
        tree = by_key(load(inv))["user:projects/-tmp-proj/abc"]
        self.assertEqual((tree["action"], tree["links"], tree["files"]), ("session", 1, 1))
        self.assertIn("user:projects/-tmp-proj/abc holds 1 link(s)", out)
        _, packed = self.pack(inv, rev, "--sessions", "all")
        self.assertEqual(bagtools.members_with(packed / "t-sessions.zip", [b"outside note", b"deep note"]), [])
        self.assertEqual([i["origin"] for i in self.ledger(packed, "sessions")["items"] if i["bundle"] == "sessions"],
                         ["projects/-tmp-proj/abc/subagents/agent-1.jsonl"])

    def test_links_inside_an_attached_folder_are_counted_and_warned_about(self):
        folder = self.sb.work / "export"
        helpers.put(folder / "chat.json", "{}")
        bagtools.make_link(folder / "first", self.outside)
        bagtools.make_link(folder / "second", self.outside)
        out, inv, rev = self.inventory("--no-user", "--attach", "export=%s" % folder)
        sentence = "the attached folder export holds 2 link(s); they are not followed and what they point to is not packed"
        self.assertIn("warning: " + sentence, out)
        self.assertEqual(sorted(by_key(load(inv))), ["attached:1:export/chat.json"])
        self.assertEqual(load(rev)["entries"], {})
        _, packed = self.pack(inv, rev)
        self.assertIn(sentence, self.ledger(packed)["warnings"])
        self.assertEqual([i["rel"] for i in self.ledger(packed)["items"]], ["chat.json"])
        self.assertEqual(bagtools.members_with(packed / "t-core.zip", [b"outside note", b"deep note"]), [])

    def test_follow_links_does_not_expand_links_inside_an_attached_folder(self):
        folder = self.sb.work / "export"
        helpers.put(folder / "chat.json", "{}")
        bagtools.make_link(folder / "first", self.outside)
        out, inv, _ = self.inventory("--no-user", "--attach", "export=%s" % folder, "--follow-links")
        self.assertIn("the attached folder export holds 1 link(s)", out)
        self.assertEqual(sorted(by_key(load(inv))), ["attached:1:export/chat.json"])


if __name__ == "__main__":
    unittest.main()
