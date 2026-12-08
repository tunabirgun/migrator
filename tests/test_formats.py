"""Text-format helpers and other small pure functions of migrator.py."""
import contextlib
import datetime
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import helpers

try:
    import tomllib
except ImportError:
    tomllib = None

m = helpers.load_module()


class FrontMatter(unittest.TestCase):
    def test_scalars_and_quotes(self):
        fields, body = m.split_frontmatter('---\nname: a\ndescription: "x: y"\nq: \'it\'\'s\'\nc: val # note\n---\nbody\n')
        self.assertEqual(fields, {"name": "a", "description": "x: y", "q": "it's", "c": "val"})
        self.assertEqual(body, "body\n")

    def test_lists(self):
        fields, _ = m.split_frontmatter("---\ninline: [a, 'b', \"c\"]\nblock:\n  - x\n  - y\ntools: Read, Grep\n---\n")
        self.assertEqual(fields["inline"], ["a", "b", "c"])
        self.assertEqual(fields["block"], ["x", "y"])
        self.assertEqual(fields["tools"], "Read, Grep")

    def test_block_scalars(self):
        fields, _ = m.split_frontmatter("---\nliteral: |\n  one\n  two\nfolded: >\n  a\n  b\n---\n")
        self.assertEqual(fields["literal"], "one\ntwo")
        self.assertEqual(fields["folded"], "a b")

    def test_nested_values_map_to_marker(self):
        text = "---\nobj:\n  k: v\ninline: {a: 1}\nitems:\n  - k: v\n---\n"
        fields, _ = m.split_frontmatter(text)
        for key in ("obj", "inline", "items"):
            self.assertIs(fields[key], m.NESTED)

    def test_no_frontmatter_returns_text_unchanged(self):
        for text in ("no front\n", "", "---\nname: a\nno end\n", "text\n---\nname: a\n---\n"):
            self.assertEqual(m.split_frontmatter(text), ({}, text))

    def test_crlf_and_alternative_terminator(self):
        self.assertEqual(m.split_frontmatter("---\r\nname: a\r\n---\r\nbody\r\n"), ({"name": "a"}, "body\n"))
        self.assertEqual(m.split_frontmatter("---\nname: a\n...\nb"), ({"name": "a"}, "b"))

    def test_empty_block(self):
        self.assertEqual(m.split_frontmatter("---\n---\nb"), ({}, "b"))


@unittest.skipIf(tomllib is None, "tomllib is available from Python 3.11")
class TomlWriters(unittest.TestCase):
    SAMPLES = ["", "plain", 'a"b', 'a """ b', '"""x', 'ends with quote"', "back\\slash", "ends with backslash\\",
               "tab\there", "\x00 \x1f \x7f", "caf" + chr(0xE9), "emoji " + chr(0x1F600), "a'''b",
               "line1\nline2", "\nstarts with newline", "trailing\n", "\\n is not a newline"]

    def test_string_round_trip(self):
        for value in self.SAMPLES + ["cr\rlone", "crlf\r\nvalue"]:
            with self.subTest(value=value):
                self.assertEqual(tomllib.loads("v = " + m.toml_string(value))["v"], value)

    def test_multiline_round_trip(self):
        for value in self.SAMPLES:
            with self.subTest(value=value):
                self.assertEqual(tomllib.loads("v = " + m.toml_multiline(value))["v"], value)

    def test_multiline_value_ending_in_a_run_of_quotes(self):
        for value in ('"""', '""""', 'x"""', '\\"""'):
            with self.subTest(value=value):
                self.assertEqual(tomllib.loads("v = " + m.toml_multiline(value))["v"], value)

    def test_multiline_normalises_crlf_only(self):
        self.assertEqual(tomllib.loads("v = " + m.toml_multiline("a\r\nb"))["v"], "a\nb")
        self.assertEqual(tomllib.loads("v = " + m.toml_multiline("a\rb"))["v"], "a\rb")

    def test_value_types(self):
        value = {"a b": [1, 2.5, True, False, "s"], "n": {"k": "v"}}
        text = "v = " + m.toml_value(value)
        self.assertEqual(tomllib.loads(text)["v"], value)

    def test_table_parses(self):
        table = {"command": "npx", "args": ["-y", "srv"], "env_vars": ["A"], "weird key": 3}
        text = m.toml_table("mcp_servers.x", table)
        self.assertEqual(tomllib.loads(text)["mcp_servers"]["x"], table)
        self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))


class TomlWriterShape(unittest.TestCase):
    def test_string_escapes(self):
        bs = chr(92)
        expected = '"a' + bs + '"b' + bs * 2 + "c" + bs + "n" + bs + "t" + bs + "r" + bs + "u0001" + bs + 'u007F"'
        self.assertEqual(m.toml_string('a"b\\c\n\t\r\x01\x7f'), expected)

    def test_string_output_is_printable_ascii_for_controls(self):
        out = m.toml_string("".join(chr(i) for i in range(32)) + chr(0x7F))
        self.assertTrue(all(0x20 <= ord(c) < 0x7F for c in out))

    def test_key_quoting(self):
        self.assertEqual(m.toml_key("a-b_9"), "a-b_9")
        self.assertEqual(m.toml_key("a b"), '"a b"')
        self.assertEqual(m.toml_key(""), '""')
        self.assertEqual(m.toml_key("a.b"), '"a.b"')

    def test_value_literals(self):
        self.assertEqual(m.toml_value(True), "true")
        self.assertEqual(m.toml_value(False), "false")
        self.assertEqual(m.toml_value(3), "3")
        self.assertEqual(m.toml_value([1, "a"]), '[1, "a"]')
        self.assertEqual(m.toml_value({"a b": 1}), '{ "a b" = 1 }')

    def test_value_without_toml_form_fails(self):
        for bad in (None, object(), b"x"):
            with self.assertRaises(m.Fail):
                m.toml_value(bad)

    def test_table_header_and_rows(self):
        self.assertEqual(m.toml_table("t.u", {"a": 1, "b": "x"}), '[t.u]\na = 1\nb = "x"\n')


class JsonAndHashing(unittest.TestCase):
    def test_dump_json_is_stable_and_utf8(self):
        a = m.dump_json({"b": 1, "a": "caf" + chr(0xE9), "c": [1, {"y": 2, "x": 1}]})
        b = m.dump_json({"c": [1, {"x": 1, "y": 2}], "a": "caf" + chr(0xE9), "b": 1})
        self.assertEqual(a, b)
        self.assertIsInstance(a, bytes)
        self.assertTrue(a.endswith(b"}\n") and not a.endswith(b"\n\n"))
        self.assertIn(("caf" + chr(0xE9)).encode("utf-8"), a)
        self.assertEqual(json.loads(a)["a"], "caf" + chr(0xE9))

    def test_dump_json_converts_unserialisable_values(self):
        self.assertEqual(json.loads(m.dump_json({"p": Path("x")}))["p"], str(Path("x")))

    def test_hash_bytes_and_stream(self):
        data = b"hello" * 500000
        expected = (hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest(), len(data))
        self.assertEqual(m.hash_bytes(data), expected)
        sink = io.BytesIO()
        self.assertEqual(m.hash_stream(io.BytesIO(data), sink), expected)
        self.assertEqual(sink.getvalue(), data)

    def test_hash_stream_limit(self):
        with self.assertRaises(m.Fail):
            m.hash_stream(io.BytesIO(b"x" * 100), limit=99)
        self.assertEqual(m.hash_stream(io.BytesIO(b"x" * 100), limit=100)[2], 100)

    def test_empty_input(self):
        self.assertEqual(m.hash_bytes(b"")[2], 0)
        self.assertEqual(m.hash_stream(io.BytesIO(b""))[0], hashlib.sha256(b"").hexdigest())


class Fingerprints(unittest.TestCase):
    def test_format_and_derivation(self):
        fp = m.fingerprint_of(b"abc")
        self.assertRegex(fp, r"^[0-9a-f]{4}(-[0-9a-f]{4}){4}$")
        self.assertEqual(fp.replace("-", ""), hashlib.sha256(b"abc").hexdigest()[:20])

    def test_changes_with_input(self):
        self.assertNotEqual(m.fingerprint_of(b"abc"), m.fingerprint_of(b"abd"))
        self.assertEqual(m.fingerprint_of(b"abc"), m.fingerprint_of(b"abc"))

    def test_comparison_ignores_case_and_separators(self):
        fp = m.fingerprint_of(b"abc")
        self.assertTrue(m.same_fingerprint(fp.upper(), fp))
        self.assertTrue(m.same_fingerprint(fp.replace("-", " "), fp))
        self.assertTrue(m.same_fingerprint(fp.replace("-", ""), fp))
        self.assertFalse(m.same_fingerprint(fp, m.fingerprint_of(b"abd")))

    def test_empty_never_matches(self):
        self.assertFalse(m.same_fingerprint("", ""))
        self.assertFalse(m.same_fingerprint("----", "----"))


class Rendering(unittest.TestCase):
    def test_fence_default(self):
        self.assertEqual(m.fence("a\nb\n\n"), ["```text", "a\nb", "```"])

    def test_fence_outgrows_inner_backticks(self):
        for run in (3, 4, 7):
            lines = m.fence("x " + "`" * run + " y")
            self.assertEqual(lines[0], "`" * (run + 1) + "text")
            self.assertEqual(lines[2], "`" * (run + 1))

    def test_fence_ignores_short_runs(self):
        self.assertEqual(m.fence("a `b` ``c``")[0], "```text")

    def test_table_layout_and_escaping(self):
        lines = m.table(["a", "b"], [["x|y", "l1\nl2"], [1, None]])
        self.assertEqual(lines[0], "| a | b |")
        self.assertEqual(lines[1], "|---|---|")
        self.assertEqual(lines[2], "| x\\|y | l1 l2 |")
        self.assertEqual(lines[3], "| 1 | None |")

    def test_table_without_rows(self):
        self.assertEqual(m.table(["a"], []), ["| a |", "|---|"])

    def test_say_is_ascii_only(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.say("caf" + chr(0xE9) + chr(0x1F600))
        out = buf.getvalue()
        self.assertTrue(out.isascii() and out.endswith("\n"))
        self.assertIn("caf", out)


class Origins(unittest.TestCase):
    def test_origin_of(self):
        self.assertEqual(m.origin_of({"origin": "a/b"}), "a/b")
        self.assertEqual(m.origin_of({"origin": "a/b", "pointer": "/x/y"}), "a/b#/x/y")
        self.assertEqual(m.origin_of({"origin": "a", "pointer": ""}), "a")

    def test_pointer_escaping_round_trips(self):
        ptr = m.pointer("a/b", "c~d", 3)
        self.assertEqual(ptr, "/a~1b/c~0d/3")
        self.assertEqual(m.resolve_pointer({"a/b": {"c~d": {"3": "hit"}}}, ptr), "hit")
        self.assertEqual(m.resolve_pointer({"a": [1, 2]}, "/a"), [1, 2])
        self.assertEqual(m.pointer(), "")

    def test_pointer_values_wildcard(self):
        doc = {"projects": {"/a": {"x": 1}, "/b": {"x": 2}, "/c": {"y": 3}}}
        found = dict(m.pointer_values(doc, "/projects/*/x"))
        self.assertEqual(found, {"/projects/~1a/x": 1, "/projects/~1b/x": 2})
        self.assertEqual(m.pointer_values(doc, "/missing"), [])
        self.assertEqual(m.pointer_values({"a": 1}, "/a/b"), [])


class HomeToken(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="migrator-test-")).resolve()
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.home = self.root / "home"
        self.home.mkdir()
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_inside_home(self):
        self.assertEqual(m.home_token(str(self.home / "sub" / "x.md")), "~/sub/x.md")

    def test_home_itself_and_outside_are_not_abbreviated(self):
        self.assertEqual(m.home_token(str(self.home)), str(self.home).replace("\\", "/"))
        outside = self.root / "other" / "y"
        self.assertEqual(m.home_token(str(outside)), str(outside).replace("\\", "/"))

    def test_sibling_with_same_prefix_is_outside(self):
        sibling = Path(str(self.home) + "-other") / "z"
        self.assertFalse(m.home_token(str(sibling)).startswith("~"))

    def test_no_backslashes_in_result(self):
        self.assertNotIn("\\", m.home_token(str(self.home / "a" / "b")))


class SafeParts(unittest.TestCase):
    def test_accepts_plain_relative_paths(self):
        self.assertEqual(m.safe_parts("a/b/c.md"), ["a", "b", "c.md"])
        self.assertEqual(m.safe_parts("SKILL.md"), ["SKILL.md"])
        self.assertEqual(m.safe_parts("a/.hidden"), ["a", ".hidden"])
        self.assertEqual(m.safe_parts("caf" + chr(0xE9) + "/x"), ["caf" + chr(0xE9), "x"])
        self.assertEqual(m.safe_parts("comx"), ["comx"])
        self.assertEqual(len(m.safe_parts("x" * 200)[0]), 200)

    def test_rejects_unsafe_paths(self):
        bad = ["", "/abs", "a\\b", "a//b", "a/", "a/./b", "a/../b", "..", ".", "a:b", "C:/x", "a/b:stream", "a ", " a", "a.",
               "a<b", "a>b", 'a"b', "a|b", "a?b", "a*b", "a\x00b", "a\x1fb", "a\x7fb", "a/\n", "x" * 201, chr(0xE9) * 101,
               None, 5, b"a", ["a"]]
        for rel in bad:
            with self.subTest(rel=rel), self.assertRaises(m.Fail):
                m.safe_parts(rel)

    def test_rejects_reserved_device_names(self):
        for name in ("CON", "con", "PRN", "AUX", "NUL", "COM1", "com9", "LPT1", "lpt9", "nul.txt", "a/aux.tar.gz", "CON.md"):
            with self.subTest(name=name), self.assertRaises(m.Fail):
                m.safe_parts(name)


class GlobAndImports(unittest.TestCase):
    def test_double_star_crosses_directories(self):
        rx = m.glob_re("skills/*/**")
        self.assertTrue(rx.match("skills/a/b/c.md"))
        self.assertTrue(rx.match("skills/a/SKILL.md"))
        self.assertFalse(rx.match("skills/a"))
        self.assertFalse(rx.match("other/a/b"))

    def test_leading_double_star_matches_zero_directories(self):
        rx = m.glob_re("**/AGENTS.md")
        self.assertTrue(rx.match("AGENTS.md"))
        self.assertTrue(rx.match("a/b/AGENTS.md"))
        self.assertFalse(rx.match("a/b/AGENTS.md.bak"))

    def test_single_star_and_question_mark_stay_in_segment(self):
        self.assertFalse(m.glob_re("*.toml").match("a/b.toml"))
        self.assertTrue(m.glob_re("*.toml").match("b.toml"))
        self.assertFalse(m.glob_re("a?c").match("a/c"))
        self.assertTrue(m.glob_re("a?c").match("abc"))

    def test_literals_are_escaped_and_case_is_ignored(self):
        self.assertFalse(m.glob_re("a.b").match("axb"))
        self.assertTrue(m.glob_re("README.MD").match("readme.md"))
        self.assertTrue(m.glob_re("a+b(1)").match("a+b(1)"))

    def test_find_imports(self):
        text = ("see @docs/a.md and `@no/code.md` and mail a@b.com\n```\n@in/fence.md\n```\n"
                "@~/x.md @./y.md, and ~~~\n@in/tilde.md\n~~~\n")
        self.assertEqual(m.find_imports(text), ["docs/a.md", "~/x.md", "./y.md"])

    def test_find_imports_none(self):
        self.assertEqual(m.find_imports("no imports here\n"), [])


class InventoryHelpers(unittest.TestCase):
    RULES = [{"match": "skills/*/**", "action": "pack", "category": "skill"},
             {"match": "projects", "tree": True, "action": "session", "category": "session"}]

    def setUp(self):
        self.rules = [dict(r, _rx=m.glob_re(r["match"])) for r in self.RULES]

    def test_classify_respects_tree_flag(self):
        self.assertEqual(m.classify("skills/a/SKILL.md", self.rules, False)["category"], "skill")
        self.assertIsNone(m.classify("skills/a/SKILL.md", self.rules, True))
        self.assertEqual(m.classify("projects", self.rules, True)["category"], "session")
        self.assertIsNone(m.classify("projects", self.rules, False))
        self.assertIsNone(m.classify("unknown.txt", self.rules, False))

    def test_itemise_keys(self):
        spec = {"keys": {"model": {"action": "pack", "category": "preferences"},
                         "mcpServers": {"action": "pack", "category": "mcp", "each": True},
                         "projects": {"action": "pack", "category": "trust",
                                      "nested": {"mcpServers": {"action": "pack", "category": "mcp", "each": True}}}},
                "default": None}
        obj = {"model": "m", "mcpServers": {"a": {"command": "x"}, "b/c": {}}, "other": 1,
               "projects": {"/p": {"mcpServers": {"db": {"url": "u"}}, "keep": True}}}
        rows = {ptr: (rule["category"], name, pkey) for ptr, rule, _, name, pkey in m.itemise(obj, spec)}
        self.assertEqual(rows["/model"], ("preferences", "model", None))
        self.assertEqual(rows["/mcpServers/a"], ("mcp", "a", None))
        self.assertEqual(rows["/mcpServers/b~1c"], ("mcp", "b/c", None))
        self.assertEqual(rows["/other"][0], "unrecognized")
        self.assertEqual(rows["/projects/~1p/mcpServers/db"], ("mcp", "db", "/p"))
        self.assertEqual(rows["/projects/~1p"], ("trust", "/p", "/p"))

    def test_itemise_does_not_mutate_input(self):
        spec = {"keys": {"projects": {"action": "pack", "category": "trust",
                                      "nested": {"mcpServers": {"action": "pack", "category": "mcp", "each": True}}}}}
        obj = {"projects": {"/p": {"mcpServers": {"db": {}}, "keep": 1}}}
        list(m.itemise(obj, spec))
        self.assertIn("mcpServers", obj["projects"]["/p"])

    def test_parse_manifest(self):
        errors = []
        listed = m.parse_manifest(b"AB12  data/objects/x\n\n" + b"cd34\tname with space.txt\n", errors, "m")
        self.assertEqual(listed, {"data/objects/x": "ab12", "name with space.txt": "cd34"})
        self.assertEqual(errors, [])

    def test_parse_manifest_problems(self):
        errors = []
        m.parse_manifest(b"abc  x\nabc  x\nnot a line\n", errors, "m")
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("twice" in e for e in errors) and any("malformed" in e for e in errors))


class PathsAndTime(unittest.TestCase):
    def test_long_path_helpers(self):
        path = os.path.join(os.getcwd(), "x")
        self.assertEqual(m.unlp(m.lp(path)), os.path.abspath(path))
        if os.name == "nt":
            self.assertTrue(m.lp(path).startswith("\\\\?\\"))
            self.assertEqual(m.lp(m.lp(path)), m.lp(path))
            self.assertEqual(m.unlp("\\\\?\\UNC\\host\\share"), "\\\\host\\share")
        else:
            self.assertEqual(m.lp(path), os.path.abspath(path))

    def test_now_utc_honours_source_date_epoch(self):
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1765000000"}):
            self.assertEqual(m.now_utc(), "2025-12-06T05:46:40Z")
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "0"}):
            self.assertEqual(m.now_utc(), "1970-01-01T00:00:00Z")

    def test_now_utc_default_shape(self):
        env = dict(os.environ)
        env.pop("SOURCE_DATE_EPOCH", None)
        with mock.patch.dict(os.environ, env, clear=True):
            stamp = m.now_utc()
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        parsed = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        self.assertLess(abs((datetime.datetime.now(datetime.timezone.utc) - parsed).total_seconds()), 120)


class FileHelpers(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="migrator-test-")).resolve()
        self.addCleanup(shutil.rmtree, str(self.dir), True)

    def test_write_new_creates_folders_and_refuses_overwrite(self):
        target = self.dir / "a" / "b" / "f.bin"
        m.write_new(str(target), b"one")
        self.assertEqual(target.read_bytes(), b"one")
        with self.assertRaises(m.Fail):
            m.write_new(str(target), b"two")
        self.assertEqual(target.read_bytes(), b"one")

    def test_read_json(self):
        good = helpers.put(self.dir / "g.json", b"\xef\xbb\xbf" + json.dumps({"a": 1}).encode("utf-8"))
        self.assertEqual(m.read_json(str(good)), {"a": 1})
        bad = helpers.put(self.dir / "b.json", "{not json")
        for path in (bad, self.dir / "missing.json"):
            with self.assertRaises(m.Fail):
                m.read_json(str(path))

    def test_is_link(self):
        real = helpers.put(self.dir / "real.txt", "x")
        self.assertFalse(m.is_link(str(real)))
        self.assertFalse(m.is_link(str(self.dir / "absent")))
        link = self.dir / "link.txt"
        try:
            os.symlink(str(real), str(link))
        except (OSError, NotImplementedError, AttributeError) as exc:
            self.skipTest("symbolic links are not available here: %s" % exc)
        self.assertTrue(m.is_link(str(link)))

    def test_tree_files_skips_links_and_is_sorted(self):
        helpers.put(self.dir / "t" / "b.txt", "b")
        helpers.put(self.dir / "t" / "sub" / "a.txt", "a")
        found = sorted(rel for rel, _ in m.tree_files(str(self.dir / "t")))
        self.assertEqual(found, ["b.txt", "sub/a.txt"])
        try:
            os.symlink(str(self.dir / "t" / "b.txt"), str(self.dir / "t" / "ln.txt"))
        except (OSError, NotImplementedError, AttributeError):
            return
        self.assertNotIn("ln.txt", [rel for rel, _ in m.tree_files(str(self.dir / "t"))])

    def test_within(self):
        sub = self.dir / "a" / "b"
        sub.mkdir(parents=True)
        self.assertTrue(m.within(str(sub), str(self.dir)))
        self.assertTrue(m.within(str(self.dir), str(self.dir)))
        self.assertFalse(m.within(str(self.dir), str(sub)))
        self.assertFalse(m.within(str(self.dir) + "-x", str(self.dir)))

    def test_unsafe_location(self):
        self.assertIsNone(m.unsafe_location(str(self.dir)))
        repo = self.dir / "repo"
        (repo / ".git").mkdir(parents=True)
        self.assertIn("git", m.unsafe_location(str(repo / "out")))
        for name in ("OneDrive - Org", "Dropbox", "iCloud Drive", "Google Drive"):
            synced = self.dir / name / "x"
            synced.mkdir(parents=True)
            self.assertIn("synchronised", m.unsafe_location(str(synced)), name)
        self.assertIsNone(m.unsafe_location(str(self.dir / "Documents")))


class TimeFormatting(unittest.TestCase):
    def test_numbers_seconds_and_milliseconds(self):
        self.assertEqual(m.fmt_time(1700000000), "2023-11-14T22:13:20Z")
        self.assertEqual(m.fmt_time(1700000000000), "2023-11-14T22:13:20Z")
        self.assertEqual(m.fmt_time(1700000000.5), "2023-11-14T22:13:20Z")

    def test_text_is_kept_and_cut(self):
        self.assertEqual(m.fmt_time(" 2026-01-01T00:00:00Z "), "2026-01-01T00:00:00Z")
        self.assertEqual(len(m.fmt_time("x" * 100)), 32)

    def test_unusable_values_give_empty_text(self):
        for value in (True, False, None, -5, 0, [], {}, 1e30):
            self.assertEqual(m.fmt_time(value), "", repr(value))


class CommandLine(unittest.TestCase):
    def test_help_and_version_exit_zero_and_bad_usage_exits_two(self):
        sb = helpers.Sandbox()
        self.addCleanup(sb.close)
        self.assertIn("migrator", sb.run("--version")[1])
        listing = sb.run("--help")[1]
        for command in ("adapters", "inventory", "pack", "verify", "plan", "apply", "enable", "promote", "rollback", "transcript", "chat"):
            self.assertIn(command, listing)
        code, _ = sb.run("verify", ok=False)
        self.assertEqual(code, 2)
        code, _ = sb.run("no-such-command", ok=False)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
