"""Hardening: fingerprint comparison, linear-time patterns, elicited and review validation, plan and promote refusals, transcript and chat edge cases."""
import contextlib
import copy
import io
import json
import os
import re
import time
import unittest
from pathlib import Path
from unittest import mock

import bagtools
import helpers
from test_review import Base

m = helpers.load_module()
ADAPTER_DIR = helpers.SCRIPT.parent.parent / "assets" / "adapters"
LONG = 300000
BOUND = 20.0


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def in_process(sandbox, argv, *patches):
    """Run the script inside this process with the sandbox environment. Returns (exit code, output)."""
    out = io.StringIO()
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(os.environ, sandbox.env, clear=True))
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(out))
        for patch in patches:
            stack.enter_context(patch)
        code = m.main([str(a) for a in argv])
    return code, out.getvalue()


def timed(function):
    start = time.monotonic()
    result = function()
    return result, time.monotonic() - start


class Fingerprints(unittest.TestCase):
    def test_only_case_spaces_and_hyphens_are_ignored(self):
        self.assertTrue(m.same_fingerprint("ABCD-ef01 2345-6789-abcd", "abcdef0123456789abcd"))
        self.assertTrue(m.same_fingerprint(" abcd ef01 ", "ABCD-EF01"))

    def test_any_other_character_fails_the_comparison(self):
        for stray in (".", "_", ":", "/", "\t" + "x", "\u00a0", "*"):
            with self.subTest(stray=stray):
                self.assertFalse(m.same_fingerprint("abcd-ef01" + stray, "abcdef01"))
                self.assertFalse(m.same_fingerprint("abcd-ef01" + stray, "abcd-ef01" + stray))

    def test_verify_refuses_a_fingerprint_with_a_stray_character(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        core, fp = sb.pack(name="fp", sessions=False)["core"]
        sb.run("verify", core, "--fingerprint", fp.upper().replace("-", " "))
        code, out = sb.run("verify", core, "--fingerprint", fp + ".", ok=None)
        self.assertEqual(code, 1, out)
        self.assertIn("migrator:", out)
        self.assertNotIn("Traceback", out)


class LinearTime(unittest.TestCase):
    def rx(self, name):
        return next(rx for n, rx in m.SECRET_RX if n == name)

    def test_url_credential_pattern_is_linear(self):
        rx = self.rx("url-credential")
        for text in (b"a" * LONG, b"a" * LONG + b":", b"x://" + b"a" * LONG, b"x://u:" + b"p" * LONG,
                     b"x://u:pass" + b"/" * LONG, b"a:" * (LONG // 2)):
            _, seconds = timed(lambda: rx.search(text))
            self.assertLess(seconds, BOUND, text[:12])

    def test_a_credential_url_after_a_long_run_of_letters_is_found(self):
        rx = self.rx("url-credential")
        hit, seconds = timed(lambda: rx.search(b"a" * LONG + b"https://user:pass123@example.com/x"))
        self.assertIsNotNone(hit)
        self.assertLess(seconds, BOUND)

    def test_remote_image_pattern_is_linear(self):
        rx = next(rx for n, rx in m.SUSPICIOUS if n == "remote-image")
        for text in ("![" + "a" * LONG, "![" * (LONG // 2), "![a](" + " " * LONG, "![" + "a" * LONG + "]( " + "\t" * LONG):
            _, seconds = timed(lambda: rx.search(text))
            self.assertLess(seconds, BOUND, text[:8])
        self.assertIsNotNone(rx.search("a" * LONG + "![alt](https://example.com/x.png)"))

    def test_a_long_single_line_is_scanned_in_time(self):
        data = ("a" * LONG).encode("ascii")
        _, seconds = timed(lambda: [rx.search(data) for _, rx in m.SECRET_RX])
        self.assertLess(seconds, BOUND)


class ElicitedLines(unittest.TestCase):
    def setUp(self):
        self.sb = helpers.Sandbox()
        self.addCleanup(self.sb.close)

    def refused(self, content):
        folder = self.sb.work / "el"
        helpers.put(folder / "memories.jsonl", content)
        code, out = self.sb.run("pack", "--elicited", folder, "--out", self.sb.work / "o", "--name", "e", ok=None)
        self.assertEqual(code, 1, out)
        self.assertNotIn("Traceback", out)
        self.assertIn("migrator:", out)
        return out

    def row(self, **extra):
        return json.dumps(dict({"id": "m1", "text": "x", "source": "model-enumeration", "reviewed": True}, **extra))

    def test_a_line_that_is_not_utf8_is_refused(self):
        bad = self.row().encode("ascii") + b"\n" + self.row(id="m2", text="x").replace("x", "\u00e9").encode("latin-1") + b"\n"
        out = self.refused(bad)
        self.assertIn("memories.jsonl line 2: not UTF-8 text", out)
        self.assertNotIn("line 1:", out)

    def test_an_id_must_be_text(self):
        for value in (5, 1.5, None, True, ["m1"]):
            with self.subTest(value=value):
                out = self.refused(self.row(id=value) + "\n")
                self.assertIn("memories.jsonl line 1: needs an id, as text,", out)


class ReviewFiles(Base):
    def setUp(self):
        super().setUp()
        self.sb.claude_home()
        self.out, self.inv, self.rev = self.inventory("--project", self.sb.project())
        self.entries = load(self.inv)["entries"]

    def test_a_bad_decision_is_refused_for_every_key(self):
        listed = load(self.rev)["entries"]
        quiet = next(e["key"] for e in self.entries if e["key"] not in listed)
        for key in (next(iter(listed)), quiet, "no/such/key"):
            for decision in ("maybe", "Include", "yes", True, 1, ""):
                with self.subTest(key=key, decision=decision):
                    review = self.review(self.rev, over={key: {"decision": decision, "reason": "r"}})
                    _, output = self.sb.run("pack", "--inventory", self.inv, "--review", review,
                                            "--out", self.sb.work / "never", "--name", "t", ok=False)
                    self.assertIn("migrator: the review file gives 1 entries a decision that is neither", output)
                    self.assertIn("(first: %s)" % key, output)
        self.assertFalse((self.sb.work / "never").exists())

    def test_null_is_accepted_as_no_decision(self):
        review = self.review(self.rev, over={self.entries[0]["key"]: {"decision": None, "reason": ""}}, drop=())
        out, _ = self.pack(self.inv, review)
        self.assertIn("core bundle:", out)

    def test_a_null_field_decision_falls_back_to_its_file(self):
        field = next(e for e in self.entries if e["kind"] == "field")
        parent = field["key"][: -len(field["pointer"]) - 1]

        def disposition(over):
            _, out = self.pack(self.inv, self.review(self.rev, over=over))
            ledger = self.bundle(out).ledger
            return next(i["disposition"] for i in ledger["items"]
                        if i["origin"] == field["origin"] and i.get("pointer") == field["pointer"])

        null = {"decision": None, "reason": ""}
        self.assertEqual(disposition({parent: {"decision": "exclude", "reason": "not wanted"}, field["key"]: null}), "excluded")
        self.assertNotEqual(disposition({parent: {"decision": "include", "reason": "ok"}, field["key"]: null}), "excluded")

    def test_findings_the_pack_did_not_raise_produce_a_note(self):
        review = self.review(self.rev, findings={"0123456789ab:github-token:1": "a reason", "ba9876543210:jwt:2": "another"})
        output, _ = self.pack(self.inv, review)
        self.assertIn("note: the review file accepts 2 finding(s) that this pack did not raise: "
                      "0123456789ab:github-token:1, ba9876543210:jwt:2", output)

    def test_no_note_when_every_accepted_finding_was_raised(self):
        output, _ = self.pack(self.inv, self.review(self.rev))
        self.assertNotIn("did not raise", output)

    def test_a_refused_sessions_bundle_leaves_no_core_build_folder(self):
        out = self.sb.work / "outx"
        out.mkdir()
        (out / "t-sessions.zip").write_bytes(b"in the way")
        _, output = self.sb.run("pack", "--inventory", self.inv, "--review", self.review(self.rev), "--out", out,
                                "--name", "t", "--sessions", "all", ok=False)
        self.assertIn("migrator: refusing to overwrite", output)
        self.assertIn("t-sessions.zip", output)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["t-sessions.zip"])
        self.assertEqual((out / "t-sessions.zip").read_bytes(), b"in the way")


class CoverageFlags(unittest.TestCase):
    def test_suspicious_text_items_are_listed_in_the_flags_table(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        core, _ = sb.pack(name="cov", sessions=False)["core"]
        bundle = bagtools.Bundle.read(core)
        flagged = [i for i in bundle.ledger["items"] if "suspicious-text" in i["flags"]]
        self.assertTrue(flagged)
        coverage = bundle.members["COVERAGE.md"].decode("utf-8")
        table = coverage.split("## Flags", 1)[1].split("\n## ", 1)[0]
        self.assertNotIn("None.", table)
        for item in flagged:
            row = next(line for line in table.splitlines() if line.startswith("| %s |" % item["id"]))
            self.assertIn("suspicious-text", row)
            self.assertIn("reads like an instruction, or holds a command or a link", row)


class PlanRefusals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.core, cls.fp = cls.sb.pack(name="pl", sessions=False)["core"]
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def target(self):
        type(self).n += 1
        return bagtools.Target(self.sb, "claude-code", "plan-%d" % self.n)

    def test_the_project_map_must_be_one_object_of_text_values(self):
        for value in ([], ["a"], "text", 5, None, {"project:1": 5}, {"project:1": ["x"]}, {"project:1": None}):
            with self.subTest(value=value):
                t = self.target()
                path = t.base / "pm.json"
                path.write_text(json.dumps(value), encoding="utf-8")
                out = t.plans / "p.json"
                _, output = self.sb.run("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", "claude-code",
                                        "--out", out, *t.root_args(), "--staging", t.staging, "--project-map", path, ok=False)
                self.assertIn("migrator: the project map needs one object that gives a folder path, as text, for each project", output)
                self.assertNotIn("Traceback", output)
                self.assertFalse(out.exists())

    def test_out_must_not_end_in_md(self):
        t = self.target()
        for name in ("plan.md", "plan.MD"):
            out = t.plans / name
            _, output = self.sb.run("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", "claude-code",
                                    "--out", out, *t.root_args(), "--staging", t.staging, ok=False)
            self.assertIn("migrator: --out must not end in .md: the readable copy of the plan takes that name", output)
            self.assertFalse(out.exists())
        self.assertFalse(t.staging.exists())

    def test_an_existing_plan_file_or_readable_copy_is_refused_before_any_write(self):
        for existing in ("plan.json", "plan.md"):
            with self.subTest(existing=existing):
                t = self.target()
                (t.plans / existing).write_bytes(b"keep")
                before = bagtools.tree(t.base)
                _, output = self.sb.run("plan", "--bundle", self.core, "--fingerprint", self.fp, "--target", "claude-code",
                                        "--out", t.plans / "plan.json", *t.root_args(), "--staging", t.staging, ok=False)
                self.assertIn("migrator: refusing to overwrite an existing file: ", output)
                self.assertIn(existing, output)
                self.assertEqual(bagtools.tree(t.base), before)
                self.assertEqual((t.plans / existing).read_bytes(), b"keep")
                self.assertFalse(t.staging.exists())


class PromoteWithoutSkillFolder(unittest.TestCase):
    def test_a_target_without_a_user_skill_folder_is_refused(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        core, fp = sb.pack(name="ps", sessions=False)["core"]
        folder = sb.work / "adapters"
        folder.mkdir()
        data = load(ADAPTER_DIR / "claude-code.json")
        del data["places"]["skill"]
        helpers.put(folder / "claude-code.json", json.dumps(data))
        for name in ("codex", "generic"):
            helpers.put(folder / (name + ".json"), (ADAPTER_DIR / (name + ".json")).read_bytes())
        t = bagtools.Target(sb, "claude-code", "nopromote")
        plan, _ = t.plan(core, fp, "--adapters", folder)
        t.apply(plan)
        item = bagtools.Bundle.read(core).item(category="elicited-memory", name="m1")["id"]
        approve = t.base / "approve.txt"
        approve.write_text(item + "\n", encoding="utf-8")
        before = bagtools.tree(sb.work)
        _, output = t.run_receipt("promote", "--approve", approve, "--confirm", ok=False)
        self.assertIn("migrator: the claude-code adapter names no user-level folder for skills, so promote has nowhere to write", output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(bagtools.tree(sb.work), before)


class TranscriptEdges(unittest.TestCase):
    def setUp(self):
        self.sb = helpers.Sandbox()
        self.addCleanup(self.sb.close)
        self.src = self.sb.work / "src"
        self.out = self.sb.work / "views"

    def views(self):
        return {p.name: p.read_text(encoding="utf-8") for p in sorted(self.out.glob("*.md"))}

    def test_a_message_with_only_tool_calls_is_rendered(self):
        doc = [{"role": "user", "content": "run it"},
               {"role": "assistant", "tool_calls": [{"function": {"name": "Bash", "arguments": "{\"command\": \"ls -la\"}"}}]}]
        helpers.put(self.src / "chat.json", json.dumps(doc))
        _, output = self.sb.run("transcript", self.src, "--out", self.out)
        text = self.views()["chat.md"]
        self.assertIn("## 2. Assistant", text)
        self.assertIn("Bash", text)
        self.assertIn("ls -la", text)
        self.assertIn("2", next(l for l in self.views()["INDEX.md"].splitlines() if "chat.json" in l))

    def test_records_without_a_session_key_join_the_record_before(self):
        records = [{"session_id": "a", "role": "user", "content": "question alpha"},
                   {"role": "assistant", "content": "reply alpha"},
                   {"session_id": "b", "role": "user", "content": "question beta"},
                   {"role": "assistant", "content": "reply beta"},
                   {"role": "user", "content": "follow-up beta"}]
        helpers.put(self.src / "log.jsonl", "".join(json.dumps(r) + "\n" for r in records))
        self.sb.run("transcript", self.src, "--out", self.out)
        views = {k: v for k, v in self.views().items() if k != "INDEX.md"}
        self.assertEqual(len(views), 2, sorted(views))
        first, second = (views[k] for k in sorted(views))
        self.assertIn("reply alpha", first)
        self.assertNotIn("beta", first)
        self.assertIn("reply beta", second)
        self.assertIn("follow-up beta", second)
        self.assertNotIn("alpha", second)

    def test_an_operating_system_error_on_one_file_leaves_the_others_rendered(self):
        for name in ("a-bad.json", "b-good.json"):
            helpers.put(self.src / name, json.dumps([{"role": "user", "content": "hello from " + name},
                                                      {"role": "assistant", "content": "hi"}]))
        original = m.read_source

        def read_source(path, is_db):
            if path.endswith("a-bad.json"):
                raise PermissionError(13, "Permission denied")
            return original(path, is_db)

        code, output = in_process(self.sb, ["transcript", self.src, "--out", self.out], mock.patch.object(m, "read_source", read_source))
        self.assertEqual(code, 0, output)
        self.assertIn("a-bad.json: not read: Permission denied", output)
        index = self.views()["INDEX.md"]
        self.assertIn("| a-bad.json |  | not read: Permission denied |", index)
        self.assertIn("hello from b-good.json", self.views()["b-good.md"])
        self.assertNotIn("a-bad.md", self.views())


class ChatNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.core, cls.fp = cls.sb.pack(name="ch", sessions=False)["core"]
        cls.bundle = bagtools.Bundle.read(cls.core)

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def test_a_taken_checks_name_stops_chat_before_anything_is_written(self):
        out = self.sb.work / "notes1"
        out.mkdir()
        (out / "notes-checks.md").write_bytes(b"keep")
        _, output = self.sb.run("chat", "--bundle", self.core, "--fingerprint", self.fp, "--out", out / "notes.md", ok=False)
        self.assertIn("migrator: refusing to overwrite an existing file: ", output)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["notes-checks.md"])
        self.assertEqual((out / "notes-checks.md").read_bytes(), b"keep")

    def test_a_taken_part_name_stops_chat_before_anything_is_written(self):
        out = self.sb.work / "notes2"
        out.mkdir()
        (out / "notes.md").write_bytes(b"keep")
        _, output = self.sb.run("chat", "--bundle", self.core, "--fingerprint", self.fp, "--out", out / "notes.md", ok=False)
        self.assertIn("refusing to overwrite an existing file", output)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["notes.md"])

    def test_the_flagged_line_ends_with_the_item_ids(self):
        out = self.sb.work / "notes3"
        _, output = self.sb.run("chat", "--bundle", self.core, "--fingerprint", self.fp, "--out", out / "notes.md")
        line = next(l for l in output.splitlines() if "read like an instruction" in l)
        ids = line.rsplit("each is marked in the notes: ", 1)[1].split(", ")
        flagged = sorted(i["id"] for i in self.bundle.ledger["items"]
                         if "suspicious-text" in i["flags"] and i["category"] in ("elicited-memory", "decision", "digest", "copied-instructions"))
        self.assertEqual(ids, flagged)
        self.assertTrue(re.match(r"^%d item\(s\) read like" % len(ids), line))


class McpUnchanged(unittest.TestCase):
    def test_same_format_stages_the_entry_unchanged_without_an_original(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        core, fp = sb.pack(name="mc", sessions=False)["core"]
        bundle = bagtools.Bundle.read(core)
        servers = [i for i in bundle.ledger["items"] if i["category"] == "mcp" and i["kind"] == "field" and i.get("payload")]
        self.assertTrue(servers)
        t = bagtools.Target(sb, "claude-code", "mcp")
        plan, _ = t.plan(core, fp, mapping={"project:1": str(t.project)})
        t.apply(plan)
        ops = t.ops(plan)
        for item in servers:
            mine = [o for o in ops if o["item"] == item["id"]]
            self.assertEqual([o["op"] for o in mine], ["stage"], (item["origin"], mine))
            self.assertFalse(any("originals" in o["dest"] for o in ops if o["item"] == item["id"]))
            value = json.loads(bundle.payload(item["id"]).decode("utf-8"))["value"]
            staged = Path(mine[0]["dest"]) if os.path.isabs(mine[0]["dest"]) else t.stage_dir() / mine[0]["dest"]
            self.assertEqual(json.loads(staged.read_text(encoding="utf-8")), {item["name"]: value})
        self.assertFalse(any("originals" in str(p) and "mcp" in str(p).lower() for p in bagtools.tree(t.staging)))


class NestedLinks(unittest.TestCase):
    def test_inventory_warns_about_linked_folders_it_did_not_enter(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        project = sb.project("lp")
        other = sb.work / "elsewhere"
        helpers.put(other / "CLAUDE.md", "# Hidden behind a link\n")
        bagtools.make_link(project / "linked", other)
        _, out = sb.run("inventory", "--harness", "claude-code", "--project", project, "--no-user",
                        "--out", sb.work / "i.json", "--review-template", sb.work / "r.json")
        self.assertRegex(out, r"the search for nested instruction files in .* did not enter 1 linked folder\(s\); "
                              r"instruction files behind them are not packed")
        self.assertNotIn("Hidden behind", (sb.work / "i.json").read_text(encoding="utf-8"))


class AdapterSchemaMessage(unittest.TestCase):
    def test_a_schema_that_is_not_the_number_one(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        for n, value in enumerate(("1", 2, True, None)):
            folder = sb.work / ("ad%d" % n)
            data = load(ADAPTER_DIR / "generic.json")
            data["schema"] = value
            helpers.put(folder / "generic.json", json.dumps(data))
            code, out = sb.run("adapters", "--adapters", folder, ok=None)
            self.assertEqual(code, 1, out)
            self.assertIn('migrator: adapter file generic.json does not follow adapter schema 1: '
                          'its "schema" value is not the number 1', out)


class EnableHelp(unittest.TestCase):
    def test_help_text(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        _, out = sb.run("enable", "--help")
        self.assertIn("Activate staged content that can run code, such as a skill, a command or an agent, one item at a time.",
                      " ".join(out.split()))
        _, listing = sb.run("--help")
        self.assertIn("Activate staged content that can run code,", " ".join(listing.split()))


if __name__ == "__main__":
    unittest.main()
