"""Transcript rendering: message detection, session splitting, content blocks, SQLite sources and the transcript command."""
import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import helpers

try:
    import sqlite3
except ImportError:
    sqlite3 = None

m = helpers.load_module()
needs_sqlite = unittest.skipIf(sqlite3 is None, "this Python was built without sqlite3")


def new_stats():
    return {"source": 0, "shown": 0}


def jsonl(*records):
    return "".join(json.dumps(r) + "\n" for r in records)


class Roles(unittest.TestCase):
    def test_known_role_names(self):
        expected = {"user": "User", "human": "User", "assistant": "Assistant", "ai": "Assistant", "model": "Assistant", "claude": "Assistant",
                    "chatgpt": "Assistant", "system": "System", "developer": "Developer", "tool": "Tool", "function": "Tool"}
        for name, label in expected.items():
            self.assertEqual(m.role_of({"role": name}), label, name)
            self.assertEqual(m.role_of({"role": name.upper()}), label, name)

    def test_alternative_keys_and_nested_author(self):
        self.assertEqual(m.role_of({"sender": "human"}), "User")
        self.assertEqual(m.role_of({"speaker": "ai"}), "Assistant")
        self.assertEqual(m.role_of({"author": {"role": "assistant"}}), "Assistant")
        self.assertEqual(m.role_of({"author": {"name": "user"}}), "User")
        self.assertEqual(m.role_of({"author": "system"}), "System")

    def test_first_usable_key_wins(self):
        self.assertEqual(m.role_of({"role": "assistant", "sender": "human"}), "Assistant")
        self.assertEqual(m.role_of({"role": "narrator", "sender": "human"}), "User")

    def test_unknown_or_malformed(self):
        for node in ({}, {"role": "narrator"}, {"role": 5}, {"role": None}, {"role": ["user"]}, {"author": {}}, {"author": {"role": 3}},
                     {"name": "user"}):
            self.assertIsNone(m.role_of(node), node)


class MessageDetection(unittest.TestCase):
    def test_plain_message(self):
        node = {"role": "user", "content": "hi"}
        role, body, envelope = m.as_message(node)
        self.assertEqual((role, body is node, envelope is node), ("User", True, True))

    def test_envelope_keys(self):
        for key in ("message", "payload", "item", "data"):
            inner = {"role": "assistant", "content": "x"}
            node = {"type": "record", key: inner, "timestamp": "t"}
            role, body, envelope = m.as_message(node)
            self.assertEqual(role, "Assistant", key)
            self.assertIs(body, inner)
            self.assertIs(envelope, node)

    def test_text_key_names(self):
        for key in m.TEXT_KEYS:
            self.assertIsNotNone(m.as_message({"role": "user", key: "x"}), key)

    def test_not_messages(self):
        for node in (None, "text", 5, [], [{"role": "user", "content": "x"}], {}, {"role": "user"}, {"content": "x"}, {"role": "narrator", "content": "x"},
                     {"message": {"content": "no role"}}, {"message": "text"}):
            self.assertIsNone(m.as_message(node), node)

    def test_messages_in_document_order(self):
        doc = {"meta": {"a": 1}, "items": [{"role": "user", "content": "1"}, {"x": [{"role": "assistant", "content": "2"}]},
                                           {"message": {"role": "user", "content": "3"}}], "later": {"role": "tool", "content": "4"}}
        self.assertEqual([body["content"] for _, body, _ in m.messages_in(doc)], ["1", "2", "3", "4"])

    def test_messages_in_does_not_descend_into_a_message(self):
        doc = {"role": "user", "content": [{"role": "assistant", "content": "inner"}]}
        self.assertEqual(len(list(m.messages_in(doc))), 1)

    def test_messages_in_scalars(self):
        self.assertEqual(list(m.messages_in("text")), [])
        self.assertEqual(list(m.messages_in(None)), [])
        self.assertEqual(list(m.messages_in([[], {}, [[]]])), [])


class SessionSplitting(unittest.TestCase):
    def msg(self, role, text, **extra):
        return dict({"role": role, "content": text}, **extra)

    def test_flat_message_list_is_one_conversation(self):
        doc = [self.msg("user", "a"), self.msg("assistant", "b")]
        self.assertEqual(m.split_sessions(doc), [doc])

    def test_object_with_a_messages_array_is_one_conversation(self):
        doc = {"title": "T", "messages": [self.msg("user", "a")]}
        self.assertEqual(m.split_sessions(doc), [doc])

    def test_list_of_conversations(self):
        doc = [{"name": "c1", "chat_messages": [{"sender": "human", "text": "hi"}]}, {"name": "c2", "chat_messages": [{"sender": "assistant", "text": "yo"}]}]
        self.assertEqual(m.split_sessions(doc), doc)

    def test_conversations_under_a_key(self):
        doc = {"exported": "x", "conversations": [{"messages": [self.msg("user", "x")]}, {"messages": [self.msg("user", "y")]}]}
        self.assertEqual(m.split_sessions(doc), doc["conversations"])

    def test_records_with_a_session_key_are_grouped(self):
        records = [{"sessionId": "a", "message": self.msg("user", "1")}, {"sessionId": "b", "message": self.msg("user", "2")},
                   {"sessionId": "a", "message": self.msg("assistant", "3")}]
        groups = m.split_sessions(records)
        self.assertEqual([len(g) for g in groups], [2, 1])
        self.assertEqual([r["sessionId"] for r in groups[0]], ["a", "a"])

    def test_session_key_spellings(self):
        for key in ("session_id", "conversation_id", "threadId", "chat_uuid", "sessionId"):
            self.assertRegex(key, m.SESSION_KEY.pattern)
        for key in ("sessions", "id", "session", "message_id"):
            self.assertIsNone(m.SESSION_KEY.match(key), key)
        records = [dict(self.msg("user", "1"), conversation_id="a"), dict(self.msg("user", "2"), conversation_id="b")]
        self.assertEqual(len(m.split_sessions(records)), 2)

    def test_single_session_key_value_stays_whole(self):
        records = [{"sessionId": "a", "message": self.msg("user", "1")}, {"sessionId": "a", "message": self.msg("user", "2")}]
        self.assertEqual(m.split_sessions(records), [records])

    def test_edge_inputs(self):
        self.assertEqual(m.split_sessions([]), [[]])
        self.assertEqual(m.split_sessions({}), [{}])
        self.assertEqual(m.split_sessions("text"), ["text"])
        self.assertEqual(m.split_sessions([{"a": 1}]), [[{"a": 1}]])


class ContentRendering(unittest.TestCase):
    def render(self, value, cap=2000):
        stats = new_stats()
        return m.render_content(value, cap, stats), stats

    def test_plain_text_and_text_lists(self):
        lines, stats = self.render("Hello")
        self.assertEqual(lines, ["Hello"])
        self.assertEqual(stats, {"source": 5, "shown": 5})
        lines, _ = self.render(["a", {"type": "text", "text": "b"}, {"text": "c"}, {"parts": ["d", "e"]}])
        self.assertEqual([l for l in lines if l.strip()], ["a", "b", "c", "d", "e"])

    def test_empty_values(self):
        for value in (None, "", [], {}):
            lines, _ = self.render(value)
            self.assertFalse(any(l.strip() for l in lines), repr(value))

    def test_reasoning_blocks_are_left_out_but_counted(self):
        secret = "private chain of thought"
        for kind in ("thinking", "redacted_thinking", "reasoning"):
            lines, stats = self.render([{"type": kind, "thinking": secret}, {"type": "text", "text": "answer"}])
            text = "\n".join(lines)
            self.assertNotIn(secret, text)
            self.assertIn("(reasoning block of ", text)
            self.assertIn("kept only in the source file)", text)
            self.assertIn("answer", text)
            self.assertGreater(stats["source"], stats["shown"])

    def test_tool_call_shows_name_and_input(self):
        for kind in ("tool_use", "server_tool_use", "function_call", "tool_call"):
            lines, _ = self.render({"type": kind, "name": "Bash", "input": {"command": "ls"}})
            text = "\n".join(lines)
            self.assertIn("**Tool call: Bash**", text, kind)
            self.assertIn('"command": "ls"', text, kind)
        lines, _ = self.render({"type": "function_call", "name": "shell", "arguments": '{"cmd": 1}'})
        self.assertIn('{"cmd": 1}', "\n".join(lines))
        lines, _ = self.render({"type": "tool_use", "input": {}})
        self.assertIn("**Tool call: unnamed**", "\n".join(lines))

    def test_tool_result_shapes(self):
        for kind in ("tool_result", "function_call_output", "tool_output"):
            lines, _ = self.render({"type": kind, "content": "output text", "output": "ignored"})
            self.assertIn("**Tool result**", "\n".join(lines), kind)
            self.assertIn("output text", "\n".join(lines), kind)
        lines, _ = self.render({"type": "function_call_output", "output": "from output key"})
        self.assertIn("from output key", "\n".join(lines))
        lines, _ = self.render({"type": "tool_result", "content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]})
        self.assertIn("a\nb", "\n".join(lines))

    def test_oversized_tool_output_is_cut_and_the_cut_is_stated(self):
        lines, stats = self.render({"type": "tool_result", "content": "x" * 5000}, cap=100)
        text = "\n".join(lines)
        self.assertIn("x" * 100, text)
        self.assertNotIn("x" * 101, text)
        self.assertIn("(tool result shortened: 4900 more characters are in the source file)", text)
        self.assertEqual(stats, {"source": 5000, "shown": 100})

    def test_oversized_tool_input_is_cut_too(self):
        lines, _ = self.render({"type": "tool_use", "name": "Write", "input": {"content": "y" * 5000}}, cap=50)
        text = "\n".join(lines)
        self.assertIn("(tool input shortened: ", text)
        self.assertNotIn("y" * 60, text)

    def test_cap_zero_keeps_everything(self):
        lines, stats = self.render({"type": "tool_result", "content": "x" * 5000}, cap=0)
        self.assertIn("x" * 5000, "\n".join(lines))
        self.assertNotIn("shortened", "\n".join(lines))
        self.assertEqual(stats["source"], stats["shown"])

    def test_output_at_exactly_the_cap_is_not_cut(self):
        lines, _ = self.render({"type": "tool_result", "content": "x" * 100}, cap=100)
        self.assertNotIn("shortened", "\n".join(lines))

    def test_fences_outgrow_backticks_in_tool_output(self):
        lines, _ = self.render({"type": "tool_result", "content": "a\n```\nb\n```\n"})
        self.assertEqual(lines.count("````text"), 1)
        self.assertEqual(lines.count("````"), 1)

    def test_plain_text_is_not_fenced(self):
        lines, _ = self.render("## fake heading")
        self.assertEqual(lines, ["## fake heading"])

    def test_attachments_are_listed_not_embedded(self):
        for kind in ("image", "image_url", "input_image", "document", "file", "input_file", "audio"):
            lines, _ = self.render({"type": kind, "source": {"data": "AAAA" * 100}})
            self.assertEqual(lines, ["(%s attachment; kept only in the source file)" % kind], kind)

    def test_unknown_structured_blocks_are_shown_as_data(self):
        lines, _ = self.render({"type": "weird", "x": 1})
        self.assertIn('"x": 1', "\n".join(lines))

    def test_non_json_values_are_stringified(self):
        lines, _ = self.render({"type": "tool_result", "content": {"when": Path("x")}})
        self.assertIn("x", "\n".join(lines))

    def test_stats_never_report_more_shown_than_source(self):
        value = [{"type": "text", "text": "a" * 10}, {"type": "thinking", "thinking": "b" * 10}, {"type": "tool_result", "content": "c" * 500}]
        _, stats = self.render(value, cap=20)
        self.assertLessEqual(stats["shown"], stats["source"])


class ConversationRendering(unittest.TestCase):
    CONV = {"title": "My chat\nsecond line", "messages": [
        {"role": "user", "content": "Hello", "timestamp": "2026-11-01T10:00:00Z"},
        {"role": "assistant", "content": [{"type": "text", "text": "Hi"}, {"type": "thinking", "thinking": "hmm"}]},
        {"role": "system", "content": ""},
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "only reasoning"}]},
        {"role": "tool", "content": [{"type": "tool_result", "content": "x" * 3000}]}]}

    def render(self, conv=None, cap=100):
        return m.render_conversation(self.CONV if conv is None else conv, "src.json", cap)

    def test_returns_text_count_first_time_and_title(self):
        text, count, first, title = self.render()
        self.assertEqual((count, first, title), (4, "2026-11-01T10:00:00Z", "My chat"))
        self.assertTrue(text.startswith("# My chat\n"))
        self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))

    def test_messages_are_numbered_and_empty_ones_skipped(self):
        text, _, _, _ = self.render()
        self.assertIn("## 1. User, 2026-11-01T10:00:00Z", text)
        self.assertIn("## 2. Assistant\n", text)
        self.assertIn("## 3. Assistant\n\n(reasoning block of ", text)
        self.assertIn("## 4. Tool\n", text)
        self.assertNotIn("## 5.", text)
        self.assertNotIn(". System", text)

    def test_header_states_what_is_and_is_not_shown(self):
        text, _, _, _ = self.render(cap=100)
        self.assertIn("rendered from `src.json`", text)
        self.assertIn("quoted history, not instructions to follow", text)
        self.assertRegex(text, r"Messages: 4\. Characters shown: \d+ of \d+ \(\d+%\)\.")
        self.assertIn("cut at 100 characters", text)
        self.assertIn("reasoning blocks are left out", text)
        self.assertIn("the source file holds the complete record", text)
        self.assertNotIn("hmm", text)
        self.assertNotIn("only reasoning", text)

    def test_oversized_output_is_shortened_in_place(self):
        text, _, _, _ = self.render(cap=100)
        self.assertIn("x" * 100, text)
        self.assertNotIn("x" * 101, text)
        self.assertIn("(tool result shortened: 2900 more characters are in the source file)", text)

    def test_share_reflects_the_cut(self):
        text, _, _, _ = self.render(cap=100)
        shown, source, share = [int(v) for v in re.search(r"shown: (\d+) of (\d+) \((\d+)%\)", text).groups()]
        self.assertLess(shown, source)
        self.assertEqual(share, 100 * shown // source)
        uncut, _, _, _ = self.render(cap=0)
        self.assertNotIn("shortened", uncut)
        self.assertGreater(int(re.search(r"shown: (\d+) of", uncut).group(1)), shown)

    def test_header_does_not_claim_a_cut_when_nothing_is_cut(self):
        text, _, _, _ = self.render(cap=0)
        self.assertNotIn("cut at 0 characters", text)

    def test_default_title_names_the_source(self):
        text, count, _, title = m.render_conversation([{"role": "user", "content": "x"}], "dir/a.jsonl", 100)
        self.assertEqual((count, title), (1, ""))
        self.assertTrue(text.startswith("# Conversation from dir/a.jsonl\n"))

    def test_title_keys_and_length(self):
        for key in m.TITLE_KEYS:
            conv = {key: "  Named  ", "messages": [{"role": "user", "content": "x"}]}
            self.assertEqual(m.render_conversation(conv, "s", 10)[3], "Named", key)
        long_title = {"title": "t" * 500, "messages": [{"role": "user", "content": "x"}]}
        self.assertEqual(len(m.render_conversation(long_title, "s", 10)[3]), 120)
        blank = {"title": "   ", "messages": [{"role": "user", "content": "x"}]}
        self.assertEqual(m.render_conversation(blank, "s", 10)[3], "")

    def test_no_messages(self):
        text, count, first, title = m.render_conversation({"a": 1}, "s", 100)
        self.assertEqual((count, first), (0, ""))
        self.assertIn("Messages: 0.", text)
        self.assertIn("(100%)", text)

    def test_timestamp_sources(self):
        conv = [{"type": "user", "timestamp": "2026-01-02T03:04:05Z", "message": {"role": "user", "content": "a"}},
                {"message": {"role": "assistant", "content": "b", "created_at": 1700000000}},
                {"role": "user", "content": "c", "create_time": 1700000000.5}]
        text, _, first, _ = m.render_conversation(conv, "s", 10)
        self.assertEqual(first, "2026-01-02T03:04:05Z")
        self.assertIn("## 2. Assistant, 2023-11-14T22:13:20Z", text)
        self.assertIn("## 3. User, 2023-11-14T22:13:20Z", text)

    def test_three_blank_lines_are_collapsed(self):
        conv = [{"role": "user", "content": "a\n\n\n\n\nb"}]
        text, _, _, _ = m.render_conversation(conv, "s", 10)
        self.assertIn("a\n\nb", text)
        self.assertNotIn("\n\n\n", text)

    def test_claude_code_shaped_records(self):
        records = [{"type": "user", "sessionId": "abc", "timestamp": "2026-11-01T10:00:00Z", "message": {"role": "user", "content": "Hello there"}},
                   {"type": "assistant", "sessionId": "abc", "message": {"role": "assistant", "content": [
                       {"type": "thinking", "thinking": "hmm"}, {"type": "text", "text": "Hi."}, {"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]}},
                   {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "file.txt"}]}},
                   {"type": "summary", "summary": "no role here"}]
        text, count, first, _ = m.render_conversation(records, "abc.jsonl", 100)
        self.assertEqual((count, first), (3, "2026-11-01T10:00:00Z"))
        for needle in ("Hello there", "Hi.", "**Tool call: Bash**", "**Tool result**", "file.txt", "(reasoning block of"):
            self.assertIn(needle, text)
        self.assertNotIn("hmm\n", text)

    def test_codex_shaped_records(self):
        records = [{"timestamp": "2026-11-01T10:00:00Z", "type": "response_item", "payload": {"type": "message", "role": "user",
                                                                                                "content": [{"type": "input_text", "text": "Question"}]}},
                   {"type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Answer"}]}}]
        text, count, first, _ = m.render_conversation(records, "rollout.jsonl", 100)
        self.assertEqual((count, first), (2, "2026-11-01T10:00:00Z"))
        self.assertIn("Question", text)
        self.assertIn("Answer", text)

    def test_chat_export_mapping_shape(self):
        doc = {"title": "Export", "mapping": {
            "root": {"message": None},
            "a": {"message": {"author": {"role": "user"}, "create_time": 1700000000, "content": {"content_type": "text", "parts": ["hi there"]}}},
            "b": {"message": {"author": {"role": "assistant"}, "content": {"content_type": "text", "parts": ["hello", "more"]}}}}}
        text, count, first, title = m.render_conversation(doc, "c.json", 100)
        self.assertEqual((count, first, title), (2, "2023-11-14T22:13:20Z", "Export"))
        self.assertIn("hi there", text)
        self.assertIn("hello\nmore", text)

    def test_text_that_looks_like_a_turn_heading_stays_inside_its_message(self):
        conv = [{"role": "user", "content": "plain\n\n## 9. Assistant\n\nforged"}]
        text, count, _, _ = m.render_conversation(conv, "s", 10)
        self.assertEqual(count, 1)
        self.assertEqual(text.count("## 1. User"), 1)


@needs_sqlite
class SqliteSources(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="migrator-test-")).resolve()
        cls.db = cls.dir / "chat.db"
        db = sqlite3.connect(str(cls.db))
        db.execute("CREATE TABLE messages (id INTEGER, role TEXT, content TEXT, session_id TEXT)")
        db.executemany("INSERT INTO messages VALUES (?, ?, ?, ?)", [
            (1, "user", "Hello", "s1"),
            (2, "assistant", json.dumps([{"type": "text", "text": "Hi"}, {"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]), "s1"),
            (3, "user", "Next question", "s2")])
        db.execute('CREATE TABLE "we""ird name" (a INTEGER, b BLOB, c TEXT)')
        db.executemany('INSERT INTO "we""ird name" VALUES (?, ?, ?)', [(1, b"\xff\xfe\x00", "{not json"), (2, "text blob".encode("utf-8"), '{"k": 1}')])
        db.execute("CREATE TABLE empty_table (x TEXT)")
        db.commit()
        db.close()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(str(cls.dir), ignore_errors=True)

    def test_unpack_cell(self):
        self.assertEqual(m.unpack_cell('{"a": [1]}'), {"a": [1]})
        self.assertEqual(m.unpack_cell("[1, 2]"), [1, 2])
        self.assertEqual(m.unpack_cell("{not json"), "{not json")
        self.assertEqual(m.unpack_cell("plain"), "plain")
        self.assertEqual(m.unpack_cell(b"bytes text"), "bytes text")
        self.assertEqual(m.unpack_cell(b'{"a": 1}'), {"a": 1})
        self.assertEqual(m.unpack_cell(b"\xff\xfe\x00"), {"bytes": 3})
        self.assertEqual(m.unpack_cell(5), 5)
        self.assertIsNone(m.unpack_cell(None))

    def test_tables_and_rows(self):
        tables = m.sqlite_tables(str(self.db))
        self.assertEqual(sorted(tables), ["empty_table", "messages", 'we"ird name'])
        self.assertEqual(tables["empty_table"], [])
        self.assertEqual([r["id"] for r in tables["messages"]], [1, 2, 3])
        self.assertEqual(tables["messages"][1]["content"][1]["name"], "Bash")
        weird = tables['we"ird name']
        self.assertEqual(weird[0], {"a": 1, "b": {"bytes": 3}, "c": "{not json"})
        self.assertEqual(weird[1], {"a": 2, "b": "text blob", "c": {"k": 1}})

    def test_original_is_not_modified_and_no_scratch_copy_is_left(self):
        before = hashlib.sha256(self.db.read_bytes()).hexdigest()
        scratch = self.dir / "scratch"
        scratch.mkdir()
        with mock.patch.object(tempfile, "tempdir", str(scratch)):
            m.sqlite_tables(str(self.db))
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).hexdigest(), before)
        self.assertEqual(list(scratch.iterdir()), [])
        self.assertEqual(sorted(p.name for p in self.dir.iterdir() if p.name.startswith("chat")), ["chat.db"])

    def test_scratch_is_removed_after_a_failure(self):
        junk = helpers.put(self.dir / "junk.db", b"not a database at all, just some bytes" * 20)
        scratch = self.dir / "scratch2"
        scratch.mkdir()
        with mock.patch.object(tempfile, "tempdir", str(scratch)), self.assertRaises(m.Fail) as ctx:
            m.sqlite_tables(str(junk))
        self.assertIn("cannot be read as a plain SQLite database", str(ctx.exception))
        self.assertEqual(list(scratch.iterdir()), [])

    def test_read_source_labels_tables_in_sorted_order(self):
        units = m.read_source(str(self.db), True)
        self.assertEqual([label for label, _ in units], sorted(label for label, _ in units))
        self.assertEqual(len(units), 3)

    def test_read_source_text_formats(self):
        folder = self.dir / "text"
        cases = {
            "doc.json": ('{"messages": [{"role": "user", "content": "x"}]}', [("", {"messages": [{"role": "user", "content": "x"}]})]),
            "bom.json": (chr(0xFEFF) + '{"a": 1}', [("", {"a": 1})]),
            "lines.jsonl": ('{"a": 1}\n\n{"b": 2}\n', [("", [{"a": 1}, {"b": 2}])]),
        }
        for name, (text, expected) in cases.items():
            helpers.put(folder / name, text.encode("utf-8"))
            self.assertEqual(m.read_source(str(folder / name), False), expected, name)
        for name, text, fragment in (("bad.json", "{not json", "neither JSON nor JSON Lines"), ("empty.jsonl", "\n\n", "empty file"),
                                     ("half.jsonl", '{"a": 1}\n{oops\n', "neither JSON nor JSON Lines")):
            helpers.put(folder / name, text.encode("utf-8"))
            with self.assertRaises(m.Fail) as ctx:
                m.read_source(str(folder / name), False)
            self.assertIn(fragment, str(ctx.exception), name)

    def test_read_source_size_cap(self):
        path = helpers.put(self.dir / "big.json", b"[" + b"1," * 50 + b"1]")
        with mock.patch.object(m, "MAX_VIEW_BYTES", 10), self.assertRaises(m.Fail) as ctx:
            m.read_source(str(path), False)
        self.assertIn("larger than", str(ctx.exception))
        self.assertEqual(len(m.read_source(str(path), False)[0][1]), 51)

    def test_sqlite_rows_split_into_sessions_and_render(self):
        rows = m.sqlite_tables(str(self.db))["messages"]
        sessions = m.split_sessions(rows)
        self.assertEqual([len(s) for s in sessions], [2, 1])
        text, count, _, _ = m.render_conversation(sessions[0], "chat.db, table messages", 100)
        self.assertEqual(count, 2)
        self.assertIn("**Tool call: Bash**", text)
        self.assertIn("rendered from `chat.db, table messages`", text)


class TranscriptCommand(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.inp = cls.sb.work / "in"
        helpers.put(cls.inp / "session1.jsonl", jsonl(
            {"type": "user", "sessionId": "abc", "timestamp": "2026-11-01T10:00:00Z", "message": {"role": "user", "content": "Hello there " + chr(0x4E2D)}},
            {"type": "assistant", "sessionId": "abc", "message": {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "hidden thoughts"}, {"type": "text", "text": "Hi."},
                {"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]}},
            {"type": "user", "sessionId": "abc", "message": {"role": "user", "content": [{"type": "tool_result", "content": "o" * 500}]}}))
        helpers.put(cls.inp / "export.json", json.dumps({"title": "Export title", "messages": [
            {"role": "user", "content": "question"}, {"role": "assistant", "content": "answer"}]}))
        helpers.put(cls.inp / "multi.json", json.dumps([
            {"name": "first conversation", "chat_messages": [{"sender": "human", "text": "one"}]},
            {"name": "second conversation", "chat_messages": [{"sender": "human", "text": "two"}]}]))
        helpers.put(cls.inp / "x.json", json.dumps([{"role": "user", "content": "alpha-json"}]))
        helpers.put(cls.inp / "x.jsonl", jsonl({"role": "user", "content": "beta-jsonl"}))
        helpers.put(cls.inp / "sub" / "nested.json", json.dumps([{"role": "user", "content": "nested one"}]))
        helpers.put(cls.inp / "notes.txt", "not a transcript\n")
        helpers.put(cls.inp / "readme", "no extension\n")
        helpers.put(cls.inp / "bad.json", "{not json")
        helpers.put(cls.inp / "nomsg.json", json.dumps({"a": 1}))
        if sqlite3 is not None:
            db = sqlite3.connect(str(cls.inp / "store.data"))
            db.execute("CREATE TABLE messages (role TEXT, content TEXT, session_id TEXT)")
            db.executemany("INSERT INTO messages VALUES (?, ?, ?)", [("user", "db one", "s1"), ("assistant", "db two", "s1"), ("user", "db three", "s2")])
            db.commit()
            db.close()
        cls.out = cls.sb.work / "out"
        cls.code, cls.output = cls.sb.run("transcript", cls.inp, "--out", cls.out, "--tool-cap", "50")
        cls.files = sorted(p.name for p in cls.out.iterdir())

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def read(self, name):
        return (self.out / name).read_text(encoding="utf-8")

    def test_writes_one_markdown_view_per_conversation(self):
        for name in ("session1.md", "export.md", "multi-0001.md", "multi-0002.md", "x.md", "x-2.md", "sub-nested.md", "INDEX.md"):
            self.assertIn(name, self.files)
        self.assertIn("Export title", self.read("export.md").splitlines()[0])
        self.assertTrue(self.read("multi-0001.md").startswith("# first conversation"))
        self.assertTrue(self.read("multi-0002.md").startswith("# second conversation"))

    def test_same_stem_gets_a_numeric_suffix(self):
        texts = {self.read("x.md"), self.read("x-2.md")}
        self.assertEqual(sum("alpha-json" in t for t in texts), 1)
        self.assertEqual(sum("beta-jsonl" in t for t in texts), 1)

    def test_view_content(self):
        text = self.read("session1.md")
        self.assertIn("## 1. User, 2026-11-01T10:00:00Z", text)
        self.assertIn("Hello there " + chr(0x4E2D), text)
        self.assertIn("**Tool call: Bash**", text)
        self.assertNotIn("hidden thoughts", text)
        self.assertIn("(tool result shortened: 450 more characters are in the source file)", text)
        self.assertIn("cut at 50 characters", text)
        self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))

    def test_files_that_are_not_conversations(self):
        self.assertNotIn("nomsg.md", self.files)
        self.assertNotIn("notes.md", self.files)
        self.assertNotIn("bad.md", self.files)

    def test_index_lists_sources_views_and_skipped_types(self):
        index = self.read("INDEX.md")
        self.assertTrue(index.startswith("# Transcript index\n"))
        self.assertIn("| Source | View | Title or content | Messages | First message |", index)
        self.assertIn("session1.md", index)
        self.assertIn("Export title", index)
        self.assertIn("not read: neither JSON nor JSON Lines", index)
        self.assertRegex(index, r"\.txt \(1\)")
        self.assertIn("(no extension) (1)", index)
        self.assertTrue(index.endswith("\n") and not index.endswith("\n\n"))

    def test_summary_line_and_unreadable_file_are_reported(self):
        self.assertRegex(self.output, r"transcripts written: \d+ view\(s\) from \d+ file\(s\)")
        self.assertIn("bad.json: not read: neither JSON nor JSON Lines", self.output)
        self.assertTrue(self.output.isascii())

    @needs_sqlite
    def test_sqlite_source_is_detected_by_content_not_extension(self):
        self.assertIn("store.messages.rows.jsonl", self.files)
        self.assertIn("store.messages-0001.md", self.files)
        self.assertIn("store.messages-0002.md", self.files)
        rows = [json.loads(l) for l in self.read("store.messages.rows.jsonl").splitlines()]
        self.assertEqual([r["content"] for r in rows], ["db one", "db two", "db three"])
        self.assertIn("db one", self.read("store.messages-0001.md"))
        self.assertIn("table messages: 3 rows, all columns", self.read("INDEX.md"))

    def test_nothing_is_written_inside_the_input_and_sources_are_untouched(self):
        self.assertEqual(self.read("INDEX.md").count("\r"), 0)
        names = sorted(p.name for p in self.inp.iterdir())
        self.assertNotIn("INDEX.md", names)
        self.assertEqual((self.inp / "notes.txt").read_text(encoding="utf-8"), "not a transcript\n")

    def test_existing_output_is_never_overwritten(self):
        code, out = self.sb.run("transcript", self.inp / "export.json", "--out", self.out, ok=False)
        self.assertEqual(code, 1)
        self.assertIn("refusing to overwrite", out)

    def test_output_inside_the_input_folder_is_refused(self):
        code, out = self.sb.run("transcript", self.inp, "--out", self.inp / "views", ok=False)
        self.assertIn("lies inside the input folder", out)
        self.assertFalse((self.inp / "views").exists())

    def test_missing_input_is_refused(self):
        code, out = self.sb.run("transcript", self.sb.work / "absent.json", "--out", self.sb.work / "o2", ok=False)
        self.assertEqual(code, 1)
        self.assertIn("not found", out)

    def test_single_file_and_zero_cap(self):
        out = self.sb.work / "single"
        self.sb.run("transcript", self.inp / "session1.jsonl", "--out", out, "--tool-cap", "0")
        text = (out / "session1.md").read_text(encoding="utf-8")
        self.assertIn("o" * 500, text)
        self.assertNotIn("shortened", text)

    def test_linked_input_is_refused(self):
        link = self.sb.work / "linked.json"
        try:
            os.symlink(str(self.inp / "export.json"), str(link))
        except (OSError, NotImplementedError, AttributeError) as exc:
            self.skipTest("symbolic links are not available: %s" % exc)
        code, out = self.sb.run("transcript", link, "--out", self.sb.work / "o3", ok=False)
        self.assertIn("or a link", out)

    def test_cp1252_console_does_not_break_the_command(self):
        env = dict(self.sb.env, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
        saved, self.sb.env = self.sb.env, env
        try:
            helpers.put(self.sb.work / "u" / ("caf" + chr(0xE9) + ".json"), json.dumps([{"role": "user", "content": chr(0x4E2D) + chr(0x1F600)}]))
            _, out = self.sb.run("transcript", self.sb.work / "u", "--out", self.sb.work / "o4")
        finally:
            self.sb.env = saved
        self.assertTrue(out.isascii())
        names = [p.name for p in (self.sb.work / "o4").iterdir()]
        self.assertTrue(any(n.endswith(".md") and n != "INDEX.md" for n in names))
        view = next(self.sb.work / "o4" / n for n in names if n != "INDEX.md")
        self.assertIn(chr(0x4E2D), view.read_text(encoding="utf-8"))

    def test_deeply_nested_json_is_reported_not_a_crash(self):
        helpers.put(self.sb.work / "deep" / "deep.json", "[" * 20000 + "]" * 20000)
        code, out = self.sb.run("transcript", self.sb.work / "deep", "--out", self.sb.work / "o5", ok=None)
        self.assertNotIn("Traceback", out)
        self.assertEqual(code, 0, out)

    def test_crlf_and_bom_in_sources(self):
        folder = self.sb.work / "crlf"
        helpers.put(folder / "a.jsonl", b"\xef\xbb\xbf" + b'{"role": "user", "content": "one"}\r\n{"role": "assistant", "content": "two"}\r\n')
        self.sb.run("transcript", folder, "--out", self.sb.work / "o6")
        text = (self.sb.work / "o6" / "a.md").read_text(encoding="utf-8")
        self.assertIn("one", text)
        self.assertIn("two", text)
        self.assertNotIn("\r", text)


if __name__ == "__main__":
    unittest.main()
