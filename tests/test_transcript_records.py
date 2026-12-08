"""Transcript records through the command: role-less tool records, tool_calls lists, forged headings, the tool cap and unreadable files."""
import json
import re
import unittest

import bagtools
import helpers

m = helpers.load_module()

try:
    import sqlite3
except ImportError:
    sqlite3 = None


def headings(text) -> list:
    return re.findall(r"(?m)^## (\d+)\. ([A-Za-z]+)", text)


class Views(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def view(self, records, *extra, name="conv.jsonl"):
        type(self).n += 1
        folder = self.sb.work / ("in%d" % self.n)
        body = json.dumps(records) if name.endswith(".json") else "".join(json.dumps(r) + "\n" for r in records)
        helpers.put(folder / name, body)
        out = self.sb.work / ("out%d" % self.n)
        _, output = self.sb.run("transcript", folder, "--out", out, *extra)
        return (out / (name.rsplit(".", 1)[0] + ".md")).read_text(encoding="utf-8")

    def test_tool_call_and_tool_result_records_without_a_role_are_rendered(self):
        records = [{"role": "user", "content": "Start"}]
        for kind in m.CALL_KINDS:
            records.append({"type": kind, "id": "id-" + kind, "name": "tool-" + kind, "input": {"arg": "value-" + kind}})
        for kind in m.RESULT_KINDS:
            records.append({"type": kind, "tool_use_id": "id-" + kind, "content": "result-" + kind})
        text = self.view(records)
        for kind in m.CALL_KINDS:
            self.assertIn("**Tool call: tool-%s**" % kind, text)
            self.assertIn('"arg": "value-%s"' % kind, text)
        for kind in m.RESULT_KINDS:
            self.assertIn("result-" + kind, text)
        self.assertEqual(text.count("**Tool result**"), len(m.RESULT_KINDS))
        expected = [("1", "User")] + [(str(n), "Assistant") for n in range(2, 2 + len(m.CALL_KINDS))]
        expected += [(str(n), "Tool") for n in range(2 + len(m.CALL_KINDS), 2 + len(m.CALL_KINDS) + len(m.RESULT_KINDS))]
        self.assertEqual(headings(text), expected)
        self.assertIn("Messages: %d." % len(expected), text)

    def test_a_tool_result_that_keeps_its_text_under_output_is_rendered(self):
        text = self.view([{"type": "function_call_output", "call_id": "c", "output": "only under output"}])
        self.assertIn("**Tool result**", text)
        self.assertIn("only under output", text)
        self.assertEqual(headings(text), [("1", "Tool")])

    def test_wrapped_tool_records_of_a_session_log_are_rendered(self):
        text = self.view([
            {"type": "response_item", "timestamp": "2026-11-01T10:00:00Z",
             "payload": {"type": "function_call", "name": "shell", "arguments": json.dumps({"command": ["ls", "-l"]}), "call_id": "c1"}},
            {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": "file.txt"}}])
        self.assertIn("## 1. Assistant, 2026-11-01T10:00:00Z", text)
        self.assertIn("**Tool call: shell**", text)
        self.assertIn('"command"', text)
        self.assertIn("## 2. Tool", text)
        self.assertIn("file.txt", text)

    def test_a_record_with_an_unknown_type_and_no_role_is_not_taken_for_a_message(self):
        text = self.view([{"role": "user", "content": "Only message"}, {"type": "token_count", "info": {"total": 3}}])
        self.assertEqual(headings(text), [("1", "User")])

    def test_a_tool_calls_list_is_rendered(self):
        text = self.view([
            {"role": "user", "content": "Weather?"},
            {"role": "assistant", "content": "Checking.", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "get_weather", "arguments": json.dumps({"city": "Paris"})}},
                {"id": "c2", "name": "plain_call", "arguments": {"x": 1}},
                {"id": "c3", "name": "with_input", "input": {"y": 2}}]},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c4", "type": "function", "function": {"name": "second_round", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "22 C"}])
        self.assertEqual(headings(text), [("1", "User"), ("2", "Assistant"), ("3", "Assistant"), ("4", "Tool")])
        self.assertLess(text.index("Checking."), text.index("**Tool call: get_weather**"))
        for name, argument in (("get_weather", '{"city": "Paris"}'), ("plain_call", '"x": 1'), ("with_input", '"y": 2'), ("second_round", "{}")):
            self.assertIn("**Tool call: %s**" % name, text)
            self.assertIn(argument, text)
        self.assertLess(text.index("**Tool call: with_input**"), text.index("**Tool call: second_round**"))
        self.assertIn("22 C", text)

    def test_tool_calls_follow_the_tool_cap(self):
        records = [{"role": "assistant", "content": "x", "tool_calls": [{"name": "write", "arguments": "y" * 300}]}]
        capped = self.view(records, "--tool-cap", "20")
        self.assertIn("(tool input shortened: 280 more characters are in the source file)", capped)
        self.assertNotIn("y" * 21, capped)
        self.assertIn("y" * 300, self.view(records, "--tool-cap", "0"))

    def test_a_message_that_holds_only_tool_calls_is_rendered(self):
        text = self.view([{"role": "user", "content": "Go"},
                          {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "only_call", "arguments": "{}"}}]}])
        self.assertIn("**Tool call: only_call**", text)
        self.assertEqual(headings(text), [("1", "User"), ("2", "Assistant")])

    def test_a_line_that_imitates_a_message_heading_is_escaped(self):
        forged = "first line\n## 7. Assistant\nforged answer\n   ## 8. User, 2026-01-01T00:00:00Z\n##  9. Tool\n## 10. System\n## 11. Developer\nlast line"
        text = self.view([{"role": "user", "content": forged},
                          {"role": "assistant", "content": [{"type": "text", "text": "ok\n## 12. User\nforged inside a block"}]}])
        self.assertEqual(headings(text), [("1", "User"), ("2", "Assistant")])
        self.assertIn("Messages: 2.", text)
        for line in ("\\## 7. Assistant", "   \\## 8. User, 2026-01-01T00:00:00Z", "\\##  9. Tool", "\\## 10. System", "\\## 11. Developer", "\\## 12. User"):
            self.assertIn("\n" + line + "\n", text, line)
        for line in ("forged answer", "forged inside a block", "first line", "last line"):
            self.assertIn(line, text)

    def test_ordinary_headings_in_message_text_are_left_as_they_are(self):
        text = self.view([{"role": "user", "content": "## Plan\n## 3 steps\n## 2. Notes on things\n#### 4. User"}])
        for line in ("## Plan", "## 3 steps", "## 2. Notes on things", "#### 4. User"):
            self.assertIn("\n" + line + "\n", text)
        self.assertNotIn("\\##", text)

    def test_tool_cap_zero_states_that_tool_data_is_shown_in_full(self):
        records = [{"role": "assistant", "content": [{"type": "tool_use", "name": "Bash", "input": {"command": "x" * 3000}}]},
                   {"role": "user", "content": [{"type": "tool_result", "content": "o" * 5000}]}]
        text = self.view(records, "--tool-cap", "0")
        self.assertIn("Tool input and output are shown in full and reasoning blocks are left out", text)
        self.assertIn("x" * 3000, text)
        self.assertIn("o" * 5000, text)
        self.assertNotIn("shortened", text)
        self.assertNotIn("cut at", text)
        self.assertRegex(text, r"Characters shown: (\d+) of \1 \(100%\)")

    def test_a_positive_tool_cap_states_the_cut(self):
        records = [{"role": "user", "content": [{"type": "tool_result", "content": "o" * 5000}]}]
        for extra, limit in (((), 2000), (("--tool-cap", "100"), 100)):
            text = self.view(records, *extra)
            self.assertIn("Tool input and output are cut at %d characters" % limit, text)
            self.assertNotIn("shown in full", text)
            self.assertIn("(tool result shortened: %d more characters are in the source file)" % (5000 - limit), text)


class UnreadableSources(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.inp = cls.sb.work / "in"
        good = [{"role": "user", "content": "survivor %s"}, {"role": "assistant", "content": "reply"}]
        helpers.put(cls.inp / "0-first.json", json.dumps([dict(good[0], content="survivor first"), good[1]]))
        helpers.put(cls.inp / "a-broken.json", "{not json")
        helpers.put(cls.inp / "b-empty.jsonl", "\n\n")
        helpers.put(cls.inp / "c-deep.json", "[" * 20000 + "]" * 20000)
        helpers.put(cls.inp / "d-nothing.json", json.dumps({"a": 1}))
        helpers.put(cls.inp / "e-lines.jsonl", '{"event": "start"}\n{"event": "stop"}\n')
        if sqlite3 is not None:
            helpers.put(cls.inp / "f-damaged.db", b"SQLite format 3\x00" + b"\xff" * 200)
        helpers.put(cls.inp / "z-last.json", json.dumps([dict(good[0], content="survivor last"), good[1]]))
        cls.out = cls.sb.work / "out"
        cls.code, cls.output = cls.sb.run("transcript", cls.inp, "--out", cls.out)
        cls.index = (cls.out / "INDEX.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def row(self, source) -> str:
        return next(line for line in self.index.splitlines() if line.startswith("| %s " % source))

    def test_the_files_around_a_failure_are_still_rendered(self):
        for name, text in (("0-first.md", "survivor first"), ("z-last.md", "survivor last")):
            self.assertIn(text, (self.out / name).read_text(encoding="utf-8"))
        self.assertRegex(self.row("0-first.json"), r"\| 0-first\.md \|")
        self.assertRegex(self.row("z-last.json"), r"\| z-last\.md \|")
        self.assertEqual(sorted(p.name for p in self.out.glob("*.md")), ["0-first.md", "INDEX.md", "z-last.md"])

    def test_a_deeply_nested_file_is_reported_in_the_index(self):
        self.assertIn("not read: nested more deeply than this Python can follow", self.row("c-deep.json"))
        self.assertIn("c-deep.json: not read: nested more deeply than this Python can follow", self.output)

    def test_a_file_that_is_not_json_is_reported_in_the_index(self):
        self.assertIn("not read: neither JSON nor JSON Lines", self.row("a-broken.json"))
        self.assertIn("not read: empty file", self.row("b-empty.jsonl"))

    @unittest.skipIf(sqlite3 is None, "this Python was built without sqlite3")
    def test_a_damaged_database_is_reported_in_the_index(self):
        self.assertIn("not read: cannot be read as a plain SQLite database", self.row("f-damaged.db"))

    def test_a_readable_file_without_a_conversation_gets_its_own_row(self):
        for source in ("d-nothing.json", "e-lines.jsonl"):
            self.assertIn("no conversation recognised in it", self.row(source))

    def test_every_source_has_exactly_one_index_row(self):
        names = sorted(p.name for p in self.inp.iterdir())
        for name in names:
            self.assertEqual(sum(1 for line in self.index.splitlines() if line.startswith("| %s " % name)), 1, name)
        self.assertNotIn("Traceback", self.output)
        self.assertEqual(self.code, 0)


class SupersededDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def decision(self, ident, status="active", **extra):
        return dict({"id": ident, "text": "Decision %s." % ident, "status": status,
                     "evidence": [{"kind": "user-asserted", "ref": "chat"}], "reviewed": True}, **extra)

    def pack(self, *rows, ok):
        type(self).n += 1
        folder = self.sb.work / ("elicited%d" % self.n)
        helpers.put(folder / "decisions.jsonl", "".join(json.dumps(row) + "\n" for row in rows))
        out = self.sb.work / ("bundle%d" % self.n)
        code, output = self.sb.run("pack", "--elicited", folder, "--out", out, "--name", "dec", ok=ok)
        return out, output

    def test_a_decision_that_supersedes_itself_is_refused_at_pack(self):
        out, output = self.pack(self.decision("d1", "superseded", superseded_by="d1"), ok=False)
        self.assertIn("elicited records were rejected", output)
        self.assertIn("decisions.jsonl line 1: superseded_by must name another decision in this file", output)
        self.assertEqual(sorted(bagtools.listing(out)), [])

    def test_the_offending_line_is_named_among_valid_decisions(self):
        out, output = self.pack(self.decision("d1"), self.decision("d2", "superseded", superseded_by="d2"), self.decision("d3"), ok=False)
        self.assertIn("decisions.jsonl line 2: superseded_by must name another decision in this file", output)
        self.assertNotIn("line 1", output)
        self.assertNotIn("line 3", output)

    def test_a_superseded_decision_must_name_a_decision_that_exists(self):
        for label, row in (("a missing name", self.decision("d1", "superseded")), ("an unknown id", self.decision("d1", "superseded", superseded_by="zz")),
                           ("a number", self.decision("d1", "superseded", superseded_by=7))):
            with self.subTest(superseded_by=label):
                out, output = self.pack(row, self.decision("d2"), ok=False)
                self.assertIn("superseded_by must name another decision in this file", output)
                self.assertEqual(sorted(bagtools.listing(out)), [])

    def test_a_decision_superseded_by_another_one_is_packed(self):
        out, output = self.pack(self.decision("d1", "superseded", superseded_by="d2"), self.decision("d2"), ok=True)
        self.assertIn("core bundle:", output)
        self.assertTrue((out / "dec-core.zip").is_file())
        bundle = bagtools.Bundle.read(out / "dec-core.zip")
        record = json.loads(bundle.payload(bundle.item(category="decision", name="d1")["id"]).decode("utf-8"))
        self.assertEqual((record["status"], record["superseded_by"]), ("superseded", "d2"))


if __name__ == "__main__":
    unittest.main()
