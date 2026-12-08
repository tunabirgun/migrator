"""Claude Science route: data folder inventory, packing, archiving on a Claude Code target and transcript views."""
import json
import os
import re
import sqlite3
import unittest
from collections import Counter
from pathlib import Path

import bagtools
import helpers

ORGS = ("org-1", "org-2")
SECRET = helpers.fake_secret()
TOKEN = helpers.fake_secret("tok")
ROWS = [(1, "c1", "user", "Hello science", '{"k": [1, 2]}'), (2, "c1", "assistant", "Plotting now", None),
        (3, "c2", "human", "Other thread", None)]


def make_db(path, rows=ROWS, wal=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    if wal:
        con.execute("pragma journal_mode=wal")
    con.execute("create table messages (id integer, conversation_id text, role text, content text, meta text)")
    con.executemany("insert into messages values (?, ?, ?, ?, ?)", rows)
    con.commit()
    if wal:
        return con
    con.close()


def science_home(sb) -> Path:
    base = sb.home / ".claude-science"
    make_db(base / "orgs/org-1/app.db")
    helpers.put(base / "orgs/org-1/files/data.csv", "a,b\n1,2\n")
    helpers.put(base / "orgs/org-2/note.json", json.dumps([{"role": "user", "content": "x", "conversation_id": "k"}]))
    helpers.put(base / "config.toml", "theme = 1\n")
    helpers.put(base / "env", "TOKEN=%s\n" % TOKEN)
    helpers.put(base / "rebuilt-environments/py/req.txt", "numpy\n")
    helpers.put(base / "bin/app", b"APPBINARY-MARKER\x00\x01")
    helpers.put(base / "logs/a.log", "LOGLINE-MARKER\n")
    helpers.put(base / "starter-environments/s/x.txt", "starter\n")
    return base


def exports(sb) -> Path:
    base = sb.work / "exports"
    helpers.put(base / "sessions/s1.json", json.dumps({"id": "s1", "messages": [{"role": "user", "content": "q"}]}))
    helpers.put(base / "artifacts/fig/plot.png", b"\x89PNG\r\n\x1a\n")
    return base


def attach(base) -> list:
    return ["--attach", "session-exports=%s" % (base / "sessions"), "--attach", "artifacts=%s" % (base / "artifacts")]


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def stamps(base) -> dict:
    return {p.relative_to(base).as_posix(): (p.stat().st_mtime_ns if p.is_file() else None) for p in Path(base).rglob("*")}


class Packed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.data = science_home(cls.sb)
        cls.exports = exports(cls.sb)
        cls.elicited = cls.sb.elicited()
        cls.before = (bagtools.tree(cls.data), bagtools.listing(cls.data), stamps(cls.data))
        cls.inv, cls.rev = cls.sb.work / "inv0.json", cls.sb.work / "rev0.json"
        cls.output = cls.sb.run("inventory", "--harness", "claude-science", *attach(cls.exports), "--out", cls.inv,
                                "--review-template", cls.rev)[1]
        cls.packed = bagtools.seal(cls.sb, "claude-science", "sci", args=attach(cls.exports), elicited=cls.elicited, sessions=True)
        cls.core, cls.core_fp = cls.packed["core"]
        cls.sessions, cls.sessions_fp = cls.packed["sessions"]
        cls.counter = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def fresh(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        return sb, science_home(sb)

    def untouched(self):
        self.assertEqual((bagtools.tree(self.data), bagtools.listing(self.data), stamps(self.data)), self.before)

    def target(self):
        type(self).counter += 1
        return bagtools.Target(self.sb, "claude-code", "ct%d" % self.counter)


class Inventory(Packed):
    def test_every_entry_of_the_data_folder_is_classified(self):
        entries = {e["key"]: (e["action"], e["category"]) for e in load(self.inv)["entries"]}
        expected = {"data:orgs/org-1": ("session", "session"), "data:orgs/org-2": ("session", "session"),
                    "data:config.toml": ("pack", "settings"), "data:env": ("non-transferable", "credentials"),
                    "data:rebuilt-environments": ("pack", "other"), "data:bin": ("exclude", "runtime"),
                    "data:logs": ("exclude", "runtime"), "data:starter-environments": ("unrecognized", "unrecognized")}
        self.assertEqual({k: v for k, v in entries.items() if k in expected}, expected)

    def test_the_three_warnings_are_repeated(self):
        for words in ("Quit Claude Science before packing", "only reads the data folder", "format is not documented"):
            self.assertIn(words, self.output)

    def test_an_unrecognized_folder_needs_a_decision_before_pack(self):
        self.assertIsNone(load(self.rev)["entries"]["data:starter-environments"]["decision"])
        _, output = self.sb.run("pack", "--inventory", self.inv, "--review", self.rev, "--out", self.sb.work / "undecided",
                                "--name", "u", "--sessions", "all", ok=False)
        self.assertIn("no decision", output)
        self.assertEqual(bagtools.listing(self.sb.work / "undecided"), set())

    def test_a_missing_data_folder_is_reported_without_failing(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        _, output = sb.run("inventory", "--harness", "claude-science", "--out", sb.work / "i.json", "--review-template", sb.work / "r.json")
        self.assertIn("does not exist", output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(load(sb.work / "i.json")["entries"], [])

    def test_a_moved_data_folder_is_read_through_the_root_flag(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        moved = science_home(sb).rename(sb.work / "moved-data")
        sb.run("inventory", "--harness", "claude-science", "--root", "data=%s" % moved, "--out", sb.work / "i.json", "--review-template", sb.work / "r.json")
        roots = {r["id"]: r for r in load(sb.work / "i.json")["roots"]}
        self.assertEqual(roots["data"]["resolved_by"], "command line")
        self.assertIn("data:orgs/org-1", {e["key"] for e in load(sb.work / "i.json")["entries"]})

    def test_the_data_folder_is_not_modified_by_inventory_and_pack(self):
        self.untouched()


class Bundles(Packed):
    def test_the_environment_file_and_its_token_stay_out_of_both_bundles(self):
        for path in (self.core, self.sessions):
            self.assertEqual(bagtools.members_with(path, bagtools.secret_needles(TOKEN)), [])
        item = bagtools.Bundle.read(self.core).item(origin="env")
        self.assertEqual(item["disposition"], "non-transferable")
        self.assertIn("set the variables again", item["action"])

    def test_program_files_and_logs_are_excluded_with_a_reason(self):
        ledger = bagtools.Bundle.read(self.core).ledger["items"]
        by_origin = {i["origin"]: i for i in ledger}
        for origin in ("bin", "logs"):
            self.assertEqual(by_origin[origin]["disposition"], "excluded")
            self.assertTrue(by_origin[origin]["reason"])
        for path in (self.core, self.sessions):
            self.assertEqual(bagtools.members_with(path, [b"APPBINARY-MARKER", b"LOGLINE-MARKER"]), [])

    def test_organisation_folders_travel_only_in_the_sessions_bundle(self):
        self.assertEqual(bagtools.members_with(self.core, [b"SQLite format 3", b"Plotting now", b"a,b\n1,2"]), [])
        members = {name for name, _ in bagtools.members_with(self.sessions, [b"SQLite format 3", b"a,b\n1,2"])}
        self.assertEqual(len(members), 2)
        core = bagtools.Bundle.read(self.core)
        sessions = bagtools.Bundle.read(self.sessions)
        self.assertEqual({i["origin"] for i in core.ledger["items"] if i["category"] == "session"} - {None},
                         {i["origin"] for i in sessions.ledger["items"] if i["category"] == "session"})
        self.assertTrue(all(i.get("payload") for i in sessions.ledger["items"] if i["category"] == "session"
                            and i["bundle"] == "sessions"))
        self.assertFalse([i for i in core.ledger["items"] if i["category"] == "session" and i["bundle"] == "core" and i.get("payload")])

    def test_a_session_glob_selects_the_same_items_as_all(self):
        inv, rev = self.sb.work / "sci-inv.json", self.sb.work / "sci-review.json"
        out = self.sb.work / "by-glob"
        self.sb.run("pack", "--inventory", inv, "--review", rev, "--elicited", self.elicited, "--out", out, "--name", "g", "--session", "orgs/*")
        again = bagtools.Bundle.read(out / "g-sessions.zip")
        first = bagtools.Bundle.read(self.sessions)
        key = lambda b: sorted((i["origin"], i["sha256"]) for i in b.ledger["items"] if i["category"] == "session")
        self.assertEqual(key(again), key(first))

    def test_the_archived_organisation_files_have_the_source_bytes(self):
        bundle = bagtools.Bundle.read(self.sessions)
        source = bagtools.tree(self.data)
        for item in bundle.ledger["items"]:
            if item["category"] == "session" and item.get("payload"):
                self.assertEqual(bagtools.sha(bundle.payload(item["id"])), source[item["origin"]], item["origin"])

    def test_both_bundles_verify_and_pass_the_gate(self):
        for path, fingerprint in self.packed.values():
            _, output = self.sb.run("verify", path, "--fingerprint", fingerprint, "--gate")
            self.assertIn("gate: 0 finding(s)", output)

    def test_the_data_folder_is_not_modified_by_verify(self):
        self.untouched()


class PackSelection(Packed):
    def test_pack_without_selecting_any_session_succeeds(self):
        packed = bagtools.seal(self.sb, "claude-science", "nosess", args=[], sessions=False)
        self.assertEqual(sorted(packed), ["core"])
        core = bagtools.Bundle.read(packed["core"][0])
        self.assertFalse([i for i in core.ledger["items"] if i["category"] == "session" and i.get("payload")])
        self.assertEqual(bagtools.members_with(packed["core"][0], [b"SQLite format 3", b"a,b\n1,2"]), [])

    def test_selecting_one_organisation_packs_only_that_folder(self):
        inv, rev = self.sb.work / "one-inv.json", self.sb.work / "one-rev.json"
        self.sb.run("inventory", "--harness", "claude-science", "--out", inv, "--review-template", rev)
        review = load(rev)
        review["entries"] = {k: {"decision": "include", "reason": "test"} for k in review["entries"]}
        rev.write_text(json.dumps(review), encoding="utf-8")
        out = self.sb.work / "one-out"
        self.sb.run("pack", "--inventory", inv, "--review", rev, "--out", out, "--name", "one", "--session", "orgs/org-1")
        sessions = bagtools.Bundle.read(out / "one-sessions.zip")
        origins = {i["origin"] for i in sessions.ledger["items"] if i["category"] == "session" and i.get("payload")}
        self.assertEqual({o.split("/")[1] for o in origins}, {"org-1"})

    def test_a_failed_pack_leaves_no_zip_in_the_output_folder(self):
        inv, rev = self.sb.work / "fail-inv.json", self.sb.work / "fail-rev.json"
        self.sb.run("inventory", "--harness", "claude-science", "--out", inv, "--review-template", rev)
        review = load(rev)
        review["entries"] = {k: {"decision": "include", "reason": "test"} for k in review["entries"]}
        rev.write_text(json.dumps(review), encoding="utf-8")
        out = self.sb.work / "fail-out"
        code, output = self.sb.run("pack", "--inventory", inv, "--review", rev, "--out", out, "--name", "f", ok=None)
        self.assertEqual([p.name for p in out.glob("*.zip")] if code else [], [])


class Gates(unittest.TestCase):
    def setUp(self):
        self.sb = helpers.Sandbox()
        self.addCleanup(self.sb.close)
        self.data = science_home(self.sb)
        self.count = 0

    def prepared(self, extra=()):
        self.count += 1
        inv, rev = self.sb.work / ("i%d.json" % self.count), self.sb.work / ("r%d.json" % self.count)
        self.sb.run("inventory", "--harness", "claude-science", *extra, "--out", inv, "--review-template", rev)
        review = load(rev)
        review["entries"] = {k: {"decision": "include", "reason": "test"} for k in review["entries"]}
        rev.write_text(json.dumps(review), encoding="utf-8")
        return inv, rev

    def pack(self, inv, rev, ok=True, name="g"):
        self.count += 1
        out = self.sb.work / ("out%d" % self.count)
        code, output = self.sb.run("pack", "--inventory", inv, "--review", rev, "--out", out, "--name", name, "--sessions", "all", ok=ok)
        return out, output

    def accept(self, inv, rev, output):
        found = re.findall(r"([0-9a-f]{12}:[a-z0-9-]+:\d+)", output)
        self.assertTrue(found, output)
        review = load(rev)
        review["findings"] = {f: "synthetic test value, not a live token" for f in found}
        rev.write_text(json.dumps(review), encoding="utf-8")
        return found

    def test_a_secret_in_an_organisation_text_file_blocks_pack_until_accepted(self):
        helpers.put(self.data / "orgs/org-2/leak.txt", "key %s\n" % SECRET)
        inv, rev = self.prepared()
        out, output = self.pack(inv, rev, ok=False)
        self.assertIn("sealing is blocked", output)
        self.assertIn("orgs/org-2/leak.txt", output)
        self.assertIn("github-token", output)
        self.assertEqual(list(out.glob("*.zip")), [])
        found = self.accept(inv, rev, output)
        out, output = self.pack(inv, rev)
        ledger = bagtools.Bundle.read(out / "g-sessions.zip").ledger
        self.assertEqual(sorted(f["id"] for f in ledger["accepted_findings"]), sorted(found))

    def test_a_secret_inside_the_database_is_found(self):
        con = sqlite3.connect(str(self.data / "orgs/org-1/app.db"))
        con.execute("insert into messages values (9, 'c9', 'user', ?, null)", ("key " + SECRET,))
        con.commit()
        con.close()
        inv, rev = self.prepared()
        out, output = self.pack(inv, rev, ok=False)
        self.assertIn("orgs/org-1/app.db", output)
        self.assertEqual(list(out.glob("*.zip")), [])

    def test_the_environment_file_token_is_neither_a_finding_nor_packed(self):
        inv, rev = self.prepared()
        out, output = self.pack(inv, rev)
        self.assertNotIn("sealing is blocked", output)
        for path in out.glob("*.zip"):
            self.assertEqual(bagtools.members_with(path, bagtools.secret_needles(TOKEN)), [])

    def test_an_attached_zip_is_unscannable_until_accepted(self):
        base = exports(self.sb)
        bagtools.write_zip(base / "artifacts/results.zip", [("inside.txt", b"inside\n")])
        inv, rev = self.prepared(attach(base))
        out, output = self.pack(inv, rev, ok=False)
        self.assertIn("unscannable-zip", output)
        self.assertIn("results.zip", output)
        self.accept(inv, rev, output)
        out, output = self.pack(inv, rev)
        self.assertEqual(len(list(out.glob("*.zip"))), 2)

    def test_a_link_inside_an_organisation_folder_is_not_followed(self):
        outside = self.sb.work / "outside"
        helpers.put(outside / "secret.txt", "OUTSIDE-MARKER\n")
        bagtools.make_link(self.data / "orgs/org-1/linked", outside)
        inv, rev = self.prepared()
        out, output = self.pack(inv, rev)
        for path in out.glob("*.zip"):
            self.assertEqual(bagtools.members_with(path, [b"OUTSIDE-MARKER", b"outside"]), [])
        self.assertEqual(bagtools.tree(outside), {"secret.txt": bagtools.sha(b"OUTSIDE-MARKER\n")})

    def test_organisation_folders_with_spaces_and_non_ascii_names_arrive_intact(self):
        name = "org " + chr(0xE9) + chr(0x4E2D) + " x"
        helpers.put(self.data / "orgs" / name / "f one.txt", "kept\n")
        inv, rev = self.prepared()
        out, _ = self.pack(inv, rev)
        fingerprint = bagtools.zip_fingerprint(out / "g-sessions.zip")
        target = bagtools.Target(self.sb, "claude-code", "odd")
        plan, _ = target.plan(out / "g-sessions.zip", fingerprint)
        target.apply(plan)
        found = [p for p in target.stage_dir().rglob("f one.txt")]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].parent.name, name)
        self.assertEqual(found[0].read_bytes(), b"kept\n")


class Target(Packed):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.t = bagtools.Target(cls.sb, "claude-code", "main")
        cls.plans = {}
        for kind, (path, fingerprint) in cls.packed.items():
            plan, _ = cls.t.plan(path, fingerprint)
            cls.t.apply(plan)
            cls.plans[kind] = plan

    def stage(self, kind) -> Path:
        return self.t.staging / self.packed[kind][1].replace("-", "")

    def test_the_core_plan_archives_exports_holds_settings_and_quarantines_records(self):
        ops = self.t.ops(self.plans["core"])
        self.assertEqual(Counter((o["op"], o["category"]) for o in ops),
                         Counter({("archive", "attachment"): 2, ("hold", "settings"): 1, ("hold", "other"): 2,
                                  ("quarantine", "elicited-memory"): 2, ("quarantine", "decision"): 1, ("quarantine", "probe"): 1,
                                  ("quarantine", "digest"): 1, ("quarantine", "copied-instructions"): 1}))
        held = {o["origin"] for o in ops if o["op"] == "hold"}
        self.assertEqual(held, {"config.toml", "rebuilt-environments/py/req.txt", "starter-environments/s/x.txt"})

    def test_the_environment_file_is_listed_for_recreation_by_hand(self):
        for text in (Path(str(self.plans["core"])[:-5] + ".md"), self.stage("core") / "MANUAL.md"):
            content = text.read_text(encoding="utf-8")
            self.assertIn("Recreate by hand", content)
            self.assertIn("env", content.split("Recreate by hand", 1)[1])

    def test_the_sessions_plan_archives_each_organisation_under_its_own_folder(self):
        ops = self.t.ops(self.plans["sessions"])
        self.assertEqual({o["op"] for o in ops}, {"archive"})
        source = bagtools.tree(self.data)
        archive = self.stage("sessions") / "archive"
        self.assertEqual(bagtools.tree(archive), {k.split("/", 1)[1]: v for k, v in source.items() if k.startswith("orgs/")})

    def test_nothing_reaches_the_claude_code_folders_and_sessions_are_not_placed(self):
        self.assertEqual(bagtools.tree(self.t.home), {})
        self.assertEqual(bagtools.tree(self.t.project), {})
        t = self.target()
        plan, _ = t.plan(self.sessions, self.sessions_fp, "--place-sessions")
        self.assertEqual({o["op"] for o in t.ops(plan)}, {"archive"})
        t.apply(plan)
        self.assertEqual(bagtools.tree(t.home), {})

    def test_claude_science_is_not_a_target(self):
        out = self.sb.work / "nope.json"
        _, output = self.sb.run("plan", "--bundle", self.core, "--fingerprint", self.core_fp, "--target", "claude-science",
                                "--out", out, ok=False)
        self.assertIn("no target adapter named 'claude-science'", output)
        self.assertFalse(out.exists())

    def test_rollback_keeps_the_staged_archive_until_asked_to_purge_it(self):
        t = self.target()
        plan, _ = t.plan(self.sessions, self.sessions_fp)
        t.apply(plan)
        archive = t.stage_dir() / "archive"
        kept = bagtools.tree(archive)
        self.assertTrue(kept)
        t.run_receipt("rollback", "--confirm")
        self.assertEqual(bagtools.tree(archive), kept)
        t.run_receipt("rollback", "--confirm", "--purge-staging", ok=None)
        self.assertEqual(bagtools.tree(t.staging), {})
        self.untouched()

    def test_views_are_rendered_from_the_staged_archive_and_leave_it_unchanged(self):
        archive = self.stage("sessions") / "archive"
        before = (bagtools.tree(archive), stamps(archive))
        views = self.sb.work / "views-main"
        self.sb.run("transcript", archive, "--out", views)
        self.assertEqual((bagtools.tree(archive), stamps(archive)), before)
        texts = {n: (views / n).read_text(encoding="utf-8") for n in bagtools.tree(views) if n.endswith(".md")}
        hello = [t for n, t in texts.items() if "Hello science" in t]
        self.assertEqual(len(hello), 1)
        self.assertNotIn("Other thread", hello[0])
        self.assertTrue([t for t in texts.values() if "Other thread" in t])
        self.untouched()


class Transcripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.archive = cls.sb.work / "archive"
        cls.live = make_db(cls.archive / "org-1/app.db", wal=True)
        cls.live.execute("create table notes (id integer, body text, blob_col blob)")
        cls.live.execute("insert into notes values (1, 'a note', ?)", (bytes(range(128, 200)),))
        cls.live.commit()
        make_db(cls.archive / "org-1/store.dat", rows=[(1, "k1", "user", "Found by header", None)])
        helpers.put(cls.archive / "org-1/broken.db", b"SQLite format 3\x00" + b"\x00" * 200 + b"garbage")
        reasoning = "SECRETREASON" * 40
        helpers.put(cls.archive / "org-2/s.json", json.dumps({"conversation_id": "z", "messages": [
            {"role": "user", "content": "Q?"},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": reasoning}, {"type": "text", "text": "Answer."},
                                              {"type": "tool_use", "name": "repl", "input": {"code": "print('abcdefghijklmnopqrstuvwxyz')"}}]}]}))
        helpers.put(cls.archive / "org-2/l.jsonl", json.dumps({"session_id": "a", "role": "user", "content": "line1"}) + "\n"
                    + json.dumps({"session_id": "b", "role": "assistant", "text": "line2"}) + "\n")
        helpers.put(cls.archive / "org-2/nothing.json", json.dumps({"k": "v"}))
        helpers.put(cls.archive / "org-2/fig.png", b"\x89PNG")
        cls.before = (bagtools.tree(cls.archive), stamps(cls.archive))
        cls.views = cls.sb.work / "views"
        cls.output = cls.sb.run("transcript", cls.archive, "--out", cls.views)[1]
        cls.after = (bagtools.tree(cls.archive), stamps(cls.archive))
        cls.names = bagtools.tree(cls.views)
        cls.texts = {n: (cls.views / n).read_text(encoding="utf-8") for n in cls.names}

    @classmethod
    def tearDownClass(cls):
        cls.live.close()
        cls.sb.close()

    def view_with(self, text):
        found = [n for n, t in self.texts.items() if text in t and n.endswith(".md") and n != "INDEX.md"]
        self.assertEqual(len(found), 1, (text, found))
        return self.texts[found[0]]

    def test_the_archived_copy_is_only_read(self):
        self.assertEqual(self.after, self.before)

    def test_rows_still_in_the_write_ahead_log_are_read(self):
        self.assertTrue(os.path.exists(str(self.archive / "org-1/app.db-wal")))
        self.assertIn("Plotting now", self.view_with("Hello science"))
        self.assertIn("Other thread", self.view_with("Other thread"))

    def test_a_database_is_recognised_by_its_header_not_its_name(self):
        self.assertIn("Found by header", self.view_with("Found by header"))

    def test_messages_are_split_by_conversation(self):
        first = self.view_with("Hello science")
        self.assertIn("Messages: 2.", first)
        self.assertNotIn("Other thread", first)
        self.assertIn("## 1. User", self.view_with("Other thread"))
        self.assertEqual(self.view_with("line1").count("## "), 1)
        self.assertNotIn("line2", self.view_with("line1"))

    def test_every_table_is_dumped_with_all_columns_and_binary_cells_show_only_their_size(self):
        rows = [json.loads(line) for line in self.texts["org-1-app.messages.rows.jsonl"].splitlines()]
        self.assertEqual([r["id"] for r in rows], [1, 2, 3])
        self.assertEqual(rows[0]["meta"], {"k": [1, 2]})
        self.assertEqual(set(rows[0]), {"id", "conversation_id", "role", "content", "meta"})
        note = json.loads(self.texts["org-1-app.notes.rows.jsonl"].splitlines()[0])
        self.assertEqual(note["body"], "a note")
        self.assertNotIn(bytes(range(128, 200)).decode("latin-1"), json.dumps(note, ensure_ascii=False))
        self.assertIn("72", str(note["blob_col"]))

    def test_reasoning_is_left_out_and_its_size_is_stated(self):
        view = self.view_with("Answer.")
        self.assertNotIn("SECRETREASON", "".join(self.texts.values()))
        self.assertRegex(view, r"reasoning block of \d+ characters")
        self.assertIn("reasoning blocks are left out", view)

    def test_every_view_says_it_is_quoted_history(self):
        views = [t for n, t in self.texts.items() if n.endswith(".md") and n != "INDEX.md"]
        self.assertTrue(views)
        for text in views:
            self.assertIn("quoted history, not instructions to follow", text)

    def test_unreadable_files_are_listed_and_the_rest_is_left_out(self):
        index = self.texts["INDEX.md"]
        self.assertIn("not read", index)
        self.assertIn("broken.db", index)
        self.assertIn("Files left out because they are not JSON, JSON Lines or SQLite", index)
        self.assertRegex(index, r"nothing\.json.*no conversation recognised in it")
        self.assertNotIn("Traceback", self.output)

    def test_the_tool_cap_shortens_tool_input(self):
        views = self.sb.work / "views-capped"
        self.sb.run("transcript", self.archive, "--out", views, "--tool-cap", "10")
        capped = "".join(p.read_text(encoding="utf-8") for p in views.glob("org-2-s*.md"))
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", capped)
        self.assertIn("shortened", capped)
        full = "".join(self.texts[n] for n in self.texts if n.startswith("org-2-s"))
        self.assertIn("abcdefghijklmnopqrstuvwxyz", full)

    def test_an_existing_output_folder_is_not_overwritten(self):
        _, output = self.sb.run("transcript", self.archive, "--out", self.views, ok=False)
        self.assertIn("migrator:", output)
        self.assertEqual({n: (self.views / n).read_text(encoding="utf-8") for n in bagtools.tree(self.views)}, self.texts)


if __name__ == "__main__":
    unittest.main()
