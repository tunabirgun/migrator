"""The sessions command: conversations written as session files that Claude Code resumes, and their move to a second home."""
import json
import re
import unittest
from pathlib import Path

import bagtools
import helpers
import test_science

LONG = "x" * 9000
EXPORT = {"title": "Assay notes", "messages": [
    {"role": "user", "created_at": "2026-10-02T09:00:00Z", "content": [{"type": "text", "text": "Count the rows."}]},
    {"role": "assistant", "created_at": "2026-10-02T09:00:05Z", "content": [
        {"type": "thinking", "thinking": "HIDDENREASONING", "signature": "s"},
        {"type": "text", "text": "Counting."},
        {"type": "tool_use", "id": "t1", "name": "run_python", "input": {"code": LONG}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "96"}]}]},
    {"role": "assistant", "content": "There are 96 rows."},
    {"role": "system", "content": "House rule."},
    {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGk="}},
                                 {"type": "image", "source": {"type": "url", "url": "https://example.org/a.png"}}]}]}


def entries(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


class Convert(unittest.TestCase):
    def setUp(self):
        self.sb = helpers.Sandbox()
        self.addCleanup(self.sb.close)
        self.project = self.sb.work / "proj"
        self.project.mkdir()
        self.source = helpers.put(self.sb.work / "exports/s1.json", json.dumps(EXPORT))
        self.folder = self.sb.home / ".claude/projects" / re.sub(r"[^A-Za-z0-9]", "-", str(self.project))

    def convert(self, *extra, source=None, ok=True):
        return self.sb.run("sessions", source or self.source, "--project", self.project, *extra, ok=ok)[1]

    def written(self):
        return sorted(self.folder.glob("*.jsonl")) if self.folder.is_dir() else []

    def test_without_confirm_nothing_is_written(self):
        output = self.convert()
        self.assertIn("nothing was written", output)
        self.assertFalse((self.sb.home / ".claude").exists())
        self.assertFalse((self.sb.home / ".migrator").exists())

    def test_the_session_file_is_a_chain_of_user_and_assistant_entries(self):
        self.convert("--confirm")
        (path,) = self.written()
        rows = entries(path)
        turns, title = rows[:-1], rows[-1]
        self.assertEqual([r["type"] for r in turns], ["user", "assistant", "user", "assistant", "user"])
        self.assertEqual([r["parentUuid"] for r in turns], [None] + [r["uuid"] for r in turns[:-1]])
        self.assertEqual({r["sessionId"] for r in rows}, {path.stem})
        self.assertEqual({r["cwd"] for r in turns}, {str(self.project)})
        self.assertEqual(title, {"type": "custom-title", "customTitle": "Assay notes", "sessionId": path.stem})
        stamps = [r["timestamp"] for r in turns]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual(stamps[0], "2026-10-02T09:00:00.000Z")
        for row in turns:
            self.assertEqual(row["message"]["role"], row["type"])
            self.assertTrue(all(b["type"] in ("text", "image") and (b["type"] != "text" or b["text"].strip()) for b in row["message"]["content"]))

    def test_tool_input_and_output_are_kept_whole_and_reasoning_is_left_out(self):
        output = self.convert("--confirm")
        text = self.written()[0].read_text(encoding="utf-8")
        self.assertIn(LONG, text)
        self.assertIn("Record of a tool call in the original session: run_python", text)
        self.assertIn("Record of a tool result in the original session", text)
        self.assertNotIn("HIDDENREASONING", text)
        self.assertIn("1 reasoning block(s) stay in the source only", output)
        self.assertIn("1 attachment block(s) stay in the source only", output)

    def test_the_first_entry_starts_with_a_note_and_other_roles_are_labelled(self):
        self.convert("--confirm")
        turns = entries(self.written()[0])[:-1]
        first = turns[0]["message"]["content"]
        self.assertIn("Session converted by migrator", first[0]["text"])
        self.assertEqual(first[1]["text"], "Count the rows.")
        last = turns[-1]["message"]["content"]
        self.assertEqual(last[0]["text"], "[System message in the original session]")
        self.assertEqual(last[2], {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGk="}})
        self.assertIn("image attachment of the original session", last[3]["text"])

    def test_a_conversation_that_opens_with_the_assistant_gets_a_user_entry_first(self):
        source = helpers.put(self.sb.work / "exports/a.json", json.dumps([{"role": "assistant", "content": "Hello."}]))
        self.convert("--confirm", source=source)
        turns = entries(self.written()[0])[:-1]
        self.assertEqual([r["type"] for r in turns], ["user", "assistant"])

    def test_a_second_run_converts_nothing_again(self):
        self.convert("--confirm")
        before = [(p.name, p.read_bytes()) for p in self.written()]
        self.assertIn("already converted", self.convert("--confirm"))
        self.assertEqual([(p.name, p.read_bytes()) for p in self.written()], before)

    def test_rollback_removes_the_sessions_and_the_folders_made_for_them(self):
        self.convert("--confirm")
        (record,) = (self.sb.home / ".migrator/sessions").glob("*.json")
        self.sb.run("rollback", "--receipt", record, "--confirm")
        self.assertFalse(self.folder.exists())
        _, output = self.sb.run("enable", "--receipt", record, "--item", "x", "--confirm", ok=False)
        self.assertNotIn("internal error", output)

    def test_a_session_changed_after_conversion_survives_rollback(self):
        self.convert("--confirm")
        (path,) = self.written()
        with open(path, "ab") as fh:
            fh.write(b'{"type":"user"}\n')
        (record,) = (self.sb.home / ".migrator/sessions").glob("*.json")
        self.sb.run("rollback", "--receipt", record, "--confirm")
        self.assertTrue(path.exists())

    def test_a_native_session_file_is_not_converted(self):
        self.convert("--confirm")
        output = self.convert("--confirm", source=self.written()[0])
        self.assertIn("already a session of this format", output)
        self.assertEqual(len(self.written()), 1)

    def test_blocking_invisible_characters_refuse_the_conversation(self):
        source = helpers.put(self.sb.work / "exports/h.json", json.dumps([{"role": "user", "content": "a" + chr(0x202E) + "b"}]))
        output = self.convert("--confirm", source=source)
        self.assertIn("refused: blocking invisible characters", output)
        self.assertEqual(self.written(), [])

    def test_a_lone_surrogate_does_not_stop_the_conversion(self):
        source = helpers.put(self.sb.work / "exports/u.json", '[{"role": "user", "content": "a\\ud800b"}]')
        self.convert("--confirm", source=source)
        self.assertEqual(len(self.written()), 1)
        self.written()[0].read_bytes().decode("utf-8")

    def test_the_same_conversation_given_twice_is_written_once(self):
        helpers.put(self.sb.work / "exports/copy.json", json.dumps(EXPORT))
        output = self.convert("--confirm", source=self.sb.work / "exports")
        self.assertIn("same conversation as an earlier source", output)
        self.assertEqual(len(self.written()), 1)

    def test_times_outside_a_plausible_range_and_odd_titles_do_not_stop_the_conversion(self):
        doc = '{"title": "t\\ud800", "messages": [{"role": "user", "timestamp": "9999-12-31T23:59:59.999999Z", "content": "a"}, ' \
              '{"role": "assistant", "timestamp": "0001-01-01T00:00:00+05:00", "content": "b"}, {"role": "user", "content": 5}]}'
        output = self.convert("--confirm", source=helpers.put(self.sb.work / "exports/odd.json", doc))
        self.assertNotIn("internal error", output)
        turns = entries(self.written()[0])[:-1]
        self.assertEqual(turns[-1]["message"]["content"][-1]["text"], "5")
        self.assertRegex(turns[0]["timestamp"], r"^20\d\d-")

    def test_a_failed_record_write_leaves_no_session_behind(self):
        helpers.put(self.sb.home / ".migrator/sessions", "a file where the record folder is needed")
        _, output = self.sb.run("sessions", self.source, "--project", self.project, "--confirm", ok=False)
        self.assertIn("migrator:", output)
        self.assertNotIn("internal error", output)
        self.assertEqual(self.written(), [])

    def test_a_target_without_a_session_format_is_refused(self):
        _, output = self.sb.run("sessions", self.source, "--project", self.project, "--target", "codex", ok=False)
        self.assertIn("no converter writes sessions", output)

    def test_a_missing_project_folder_is_refused(self):
        _, output = self.sb.run("sessions", self.source, "--project", self.sb.work / "absent", "--confirm", ok=False)
        self.assertIn("--project must be an existing folder", output)

    def test_the_converted_session_moves_to_a_second_home_byte_for_byte(self):
        self.convert("--confirm")
        (path,) = self.written()
        inventory, out = self.sb.work / "inv.json", self.sb.work / "out"
        self.sb.run("inventory", "--harness", "claude-code", "--out", inventory)
        _, output = self.sb.run("pack", "--inventory", inventory, "--sessions", "all", "--out", out, "--name", "hop")
        target = bagtools.Target(self.sb, "claude-code", "second")
        plan, _ = target.plan(out / "hop-sessions.zip", helpers.fingerprint_in(output, "sessions"), "--place-sessions",
                              mapping={self.folder.name: str(target.project)})
        target.apply(plan)
        placed = target.root("user") / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(target.project)) / path.name
        self.assertEqual(placed.read_bytes(), path.read_bytes())


class FromAnImport(test_science.Packed):
    def test_archived_sessions_of_an_import_are_converted_and_recorded_in_its_receipt(self):
        t = self.target()
        plan, _ = t.plan(self.sessions, self.sessions_fp)
        t.apply(plan)
        _, output = t.run_receipt("sessions", "--project", t.project, "--confirm")
        folder = t.root("user") / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(t.project))
        files = sorted(folder.glob("*.jsonl"))
        self.assertGreaterEqual(len(files), 3, output)
        self.assertIn("Hello science", "".join(p.read_text(encoding="utf-8") for p in files))
        receipt = json.loads(t.receipt().read_text(encoding="utf-8"))
        self.assertEqual(sorted(r["path"] for r in receipt["written"] if r["op"] == "session"), sorted(map(str, files)))
        t.run_receipt("rollback", "--confirm")
        self.assertFalse(folder.exists())
        self.assertTrue((t.stage_dir() / "archive").is_dir())
        self.untouched()


if __name__ == "__main__":
    unittest.main()
