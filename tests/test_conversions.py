"""Format conversions between harnesses, and the path functions that keep writes inside their roots."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import helpers

try:
    import tomllib
except ImportError:
    tomllib = None

m = helpers.load_module()
needs_toml = unittest.skipIf(tomllib is None, "tomllib is available from Python 3.11")


def md_agent(name="helper", description="Helps with things.", body="You are a helper.\n", extra=""):
    return ("---\nname: %s\ndescription: %s\n%s---\n\n%s" % (name, description, extra, body)).encode("utf-8")


class AgentMarkdownToToml(unittest.TestCase):
    def test_converts_and_reports_unmapped_keys(self):
        data, notes = m.agent_md_to_toml(md_agent(extra="tools: Read, Grep\nmodel: x\n"))
        self.assertEqual(notes, ["frontmatter keys without a counterpart: model, tools"])
        self.assertIn(b'name = "helper"', data)
        self.assertIn(b'description = "Helps with things."', data)
        self.assertIn(b"developer_instructions", data)

    def test_no_notes_when_nothing_is_lost(self):
        data, notes = m.agent_md_to_toml(md_agent())
        self.assertEqual(notes, [])
        self.assertTrue(data.endswith(b'"""\n'))

    def test_refuses_without_plain_name_and_description(self):
        cases = [b"no frontmatter", b"---\nname: a\n---\nbody", b"---\ndescription: d\n---\nbody", b"---\nname: [a]\ndescription: d\n---\nb",
                 b"---\nname: a\ndescription:\n  - x\n---\nb", b"---\nname: \"\"\ndescription: d\n---\nb", b"---\nname: a\ndescription: {x: 1}\n---\nb"]
        for text in cases:
            with self.subTest(text=text[:30]):
                data, notes = m.agent_md_to_toml(text)
                self.assertIsNone(data)
                self.assertEqual(notes, ["the frontmatter has no plain name and description"])

    def test_multiline_description_is_kept(self):
        data, _ = m.agent_md_to_toml(b"---\nname: a\ndescription: |\n  first\n  second\n---\nbody\n")
        self.assertIn(b'description = "first\\nsecond"', data)

    def test_byte_order_mark_and_crlf(self):
        data, _ = m.agent_md_to_toml(b"\xef\xbb\xbf---\r\nname: a\r\ndescription: d\r\n---\r\nline1\r\nline2\r\n")
        self.assertIsNotNone(data)
        self.assertNotIn(b"\r", data)

    @needs_toml
    def test_output_parses_and_carries_the_three_fields(self):
        body = 'Quote " and \'\'\' and \\ backslash\n\ttabbed\n\nSecond paragraph ' + chr(0xE9) + chr(0x4E2D) + "\n"
        data, _ = m.agent_md_to_toml(md_agent(description="Has: colon, and \"quotes\"", body=body))
        parsed = tomllib.loads(data.decode("utf-8"))
        self.assertEqual(parsed["name"], "helper")
        self.assertEqual(parsed["description"], 'Has: colon, and "quotes"')
        self.assertEqual(parsed["developer_instructions"], body)

    @needs_toml
    def test_never_returns_content_that_reads_back_differently(self):
        for body in ('ends with a quote"\n', 'ends with quotes """', '"""', 'x\n"""\n', "\\", "ends with backslash\\"):
            with self.subTest(body=body):
                data, notes = m.agent_md_to_toml(md_agent(body=body))
                if data is not None:
                    self.assertEqual(tomllib.loads(data.decode("utf-8"))["developer_instructions"].strip("\n"), body.strip("\n"))
                else:
                    self.assertTrue(notes)

    def test_body_with_quotes_at_the_end_is_converted(self):
        data, notes = m.agent_md_to_toml(md_agent(body='Say "hello"\n'))
        self.assertIsNotNone(data, notes)


@needs_toml
class AgentTomlToMarkdown(unittest.TestCase):
    TOML = 'name = "helper"\ndescription = "Helps with things."\ndeveloper_instructions = """\nYou are a helper.\n"""\n'

    def test_converts(self):
        data, notes = m.agent_toml_to_md(self.TOML.encode("utf-8"))
        self.assertEqual(notes, [])
        fields, body = m.split_frontmatter(data.decode("utf-8"))
        self.assertEqual(fields, {"name": "helper", "description": "Helps with things."})
        self.assertEqual(body.strip(), "You are a helper.")

    def test_unmapped_keys_are_reported(self):
        data, notes = m.agent_toml_to_md((self.TOML + 'model = "m"\nsandbox_mode = "x"\n[mcp_servers.a]\ncommand = "c"\n').encode("utf-8"))
        self.assertIsNotNone(data)
        self.assertEqual(notes, ["keys without a counterpart: mcp_servers, model, sandbox_mode"])

    def test_refusals(self):
        for text, fragment in (('name = "a"\ndescription = "d"\n', "lacks name, description or developer_instructions"),
                               ('name = "a"\ndescription = ""\ndeveloper_instructions = "x"\n', "lacks"),
                               ('name = 5\ndescription = "d"\ndeveloper_instructions = "x"\n', "lacks"),
                               ("name = = =", "not valid TOML")):
            with self.subTest(text=text[:20]):
                data, notes = m.agent_toml_to_md(text.encode("utf-8"))
                self.assertIsNone(data)
                self.assertIn(fragment, notes[0])
        data, notes = m.agent_toml_to_md(b"\xff\xfe\x00")
        self.assertIsNone(data)

    def test_special_characters_survive_the_frontmatter(self):
        text = "name = %s\ndescription = %s\ndeveloper_instructions = %s\n" % (
            m.toml_string("a: b"), m.toml_string('line1\nline2 "q" # not a comment'), m.toml_multiline("Body " + chr(0xE9) + "\n"))
        data, _ = m.agent_toml_to_md(text.encode("utf-8"))
        fields, body = m.split_frontmatter(data.decode("utf-8"))
        self.assertEqual(fields["name"], "a: b")
        self.assertEqual(fields["description"], 'line1\nline2 "q" # not a comment')
        self.assertEqual(body.strip(), "Body " + chr(0xE9))

    def test_round_trip_through_markdown_and_back(self):
        original = md_agent(name="rt", description="Round trip: yes", body="Line one.\n\nLine \"two\" with 'quotes' and \\ slash.\n")
        toml_bytes, _ = m.agent_md_to_toml(original)
        md_bytes, notes = m.agent_toml_to_md(toml_bytes)
        self.assertEqual(notes, [])
        before, body_before = m.split_frontmatter(original.decode("utf-8"))
        after, body_after = m.split_frontmatter(md_bytes.decode("utf-8"))
        self.assertEqual((after["name"], after["description"]), (before["name"], before["description"]))
        self.assertEqual(body_after.strip("\n"), body_before.strip("\n"))
        again, _ = m.agent_md_to_toml(md_bytes)
        self.assertEqual(again, toml_bytes)


class CommandToSkill(unittest.TestCase):
    def test_frontmatter_description_and_body(self):
        name, data, notes = m.command_to_skill("review", b"---\ndescription: Review a change\n---\n\nReview the change.\n")
        self.assertEqual(name, "review")
        fields, body = m.split_frontmatter(data.decode("utf-8"))
        self.assertEqual(fields, {"name": "review", "description": "Review a change"})
        self.assertEqual(body.strip(), "Review the change.")
        self.assertEqual(notes, [])

    def test_argument_placeholders_are_reported(self):
        for body in ("Review $ARGUMENTS now", "first $1 second", "home $HOME_DIR", "x $ARGUMENTS"):
            with self.subTest(body=body):
                _, _, notes = m.command_to_skill("x", body.encode("utf-8"))
                self.assertIn("argument placeholders are not substituted when this runs as a skill", notes)
        for body in ("costs a few dollars or $x", "no placeholder", "a$B lower $lower"):
            _, _, notes = m.command_to_skill("x", body.encode("utf-8"))
            self.assertFalse(any("placeholder" in n for n in notes), body)

    def test_dropped_frontmatter_keys_are_reported(self):
        _, data, notes = m.command_to_skill("x", b"---\ndescription: d\nallowed-tools: Bash\nargument-hint: x\n---\nbody")
        self.assertEqual(notes, ["frontmatter keys dropped: allowed-tools, argument-hint"])
        self.assertNotIn(b"allowed-tools", data)

    def test_description_falls_back_to_the_first_text_line_then_to_a_default(self):
        _, data, _ = m.command_to_skill("x", b"# Title line\n\nbody\n")
        self.assertEqual(m.split_frontmatter(data.decode("utf-8"))[0]["description"], "Title line")
        _, data, _ = m.command_to_skill("my-cmd", b"")
        self.assertEqual(m.split_frontmatter(data.decode("utf-8"))[0]["description"], "Converted from the command my-cmd.")

    def test_description_is_capped(self):
        _, data, _ = m.command_to_skill("x", b"---\ndescription: " + b"d" * 3000 + b"\n---\nbody")
        self.assertEqual(len(m.split_frontmatter(data.decode("utf-8"))[0]["description"]), 1024)
        _, data, _ = m.command_to_skill("x", b"z" * 500)
        self.assertEqual(len(m.split_frontmatter(data.decode("utf-8"))[0]["description"]), 200)

    def test_names_are_normalised_to_valid_skill_names(self):
        for stem, expected in (("My_Command.Name", "my-command-name"), ("Review", "review"), ("a  b", "a-b"), ("--x--", "x"),
                               ("v2.1", "v2-1"), ("Caf" + chr(0xE9), "caf")):
            with self.subTest(stem=stem):
                name, data, _ = m.command_to_skill(stem, b"body")
                self.assertEqual(name, expected)
                self.assertRegex(name, m.SKILL_NAME.pattern)
                self.assertEqual(m.split_frontmatter(data.decode("utf-8"))[0]["name"], name)

    def test_unusable_names_are_refused(self):
        for stem in ("___", "", "...", chr(0x4E2D) * 3, "a" * 65):
            with self.subTest(stem=stem):
                name, data, notes = m.command_to_skill(stem, b"body")
                self.assertEqual((name, data), (None, None))
                self.assertEqual(notes, ["the command name cannot become a valid skill name"])

    def test_body_is_kept_verbatim(self):
        _, data, _ = m.command_to_skill("x", b"---\ndescription: d\n---\n\n\nLine 1\n\n```sh\nls\n```\n")
        self.assertTrue(data.decode("utf-8").endswith("Line 1\n\n```sh\nls\n```\n"))

    def test_inline_shell_stays_visible_to_the_gate(self):
        _, data, _ = m.command_to_skill("x", b"---\ndescription: d\n---\nBranch: !`git branch`\n")
        self.assertEqual(m.exec_reasons("skill", "x/SKILL.md", data), ["inline shell injection"])


class McpConversion(unittest.TestCase):
    STDIO = {"command": "npx", "args": ["-y", "srv"], "env": {"KEY": "${KEY}", "RAW": "<redacted:env-value>", "PLAIN": "x"}}
    HTTP = {"type": "http", "url": "https://example.com/mcp",
            "headers": {"Authorization": "Bearer ${TOK}", "X-Id": "${ID}", "X-Raw": "<redacted:header-value>", "X-Plain": "v"}}

    def test_claude_stdio_to_codex(self):
        text, extension, notes = m.mcp_convert("files", self.STDIO, "claude-json", "codex-toml")
        self.assertEqual(extension, ".toml")
        self.assertIn("[mcp_servers.files]", text)
        self.assertIn('command = "npx"', text)
        self.assertIn('args = ["-y", "srv"]', text)
        self.assertIn('env_vars = ["KEY", "PLAIN", "RAW"]', text)
        self.assertNotIn("redacted", text)
        self.assertEqual(len(notes), 1)
        self.assertIn("their values were not carried: PLAIN, RAW", notes[0])

    @needs_toml
    def test_codex_output_parses(self):
        for name in ("files", "needs quoting", "a.b"):
            with self.subTest(name=name):
                text, _, _ = m.mcp_convert(name, self.STDIO, "claude-json", "codex-toml")
                self.assertEqual(tomllib.loads(text)["mcp_servers"][name]["command"], "npx")

    def test_claude_http_to_codex(self):
        text, extension, notes = m.mcp_convert("db", self.HTTP, "claude-json", "codex-toml")
        self.assertIn('url = "https://example.com/mcp"', text)
        self.assertIn('bearer_token_env_var = "TOK"', text)
        self.assertIn('env_http_headers = { X-Id = "ID" }', text)
        self.assertIn('http_headers = { X-Plain = "v" }', text)
        self.assertNotIn("redacted", text)
        self.assertEqual(notes, ["header X-Raw must be supplied again on the target"])

    def test_unknown_transport_and_extra_fields_are_reported(self):
        text, _, notes = m.mcp_convert("s", {"type": "sse", "url": "https://x/sse", "alwaysLoad": True, "timeout": 1500}, "claude-json", "codex-toml")
        self.assertIn('url = "https://x/sse"', text)
        self.assertIn("tool_timeout_sec = 2", text)
        self.assertTrue(any("alwaysLoad" in n for n in notes))
        self.assertTrue(any("sse has no documented counterpart" in n for n in notes))
        self.assertTrue(any("milliseconds" in n for n in notes))

    def test_streamable_http_and_default_transport(self):
        for server in ({"type": "streamable-http", "url": "https://x"}, {"url": "https://x"}, {"type": "http", "url": "https://x"}):
            text, _, notes = m.mcp_convert("s", server, "claude-json", "codex-toml")
            self.assertIn('url = "https://x"', text)
            self.assertFalse(any("no documented counterpart" in n for n in notes), server)

    def test_codex_stdio_to_claude(self):
        server = {"command": "npx", "args": ["a"], "env": {"K": "v"}, "env_vars": ["TOK"], "tool_timeout_sec": 30, "startup_timeout_sec": 5}
        text, extension, notes = m.mcp_convert("c x", server, "codex-toml", "claude-json")
        self.assertEqual(extension, ".json")
        entry = json.loads(text)["c x"]
        self.assertEqual(entry, {"type": "stdio", "command": "npx", "args": ["a"], "env": {"K": "v", "TOK": "${TOK}"}, "timeout": 30000})
        self.assertTrue(any("startup_timeout_sec" in n for n in notes))
        self.assertTrue(any("milliseconds" in n for n in notes))

    def test_codex_http_to_claude(self):
        server = {"url": "https://h/mcp", "bearer_token_env_var": "MYTOK", "http_headers": {"A": "b"}, "env_http_headers": {"X-K": "KVAR"}}
        text, _, notes = m.mcp_convert("h", server, "codex-toml", "claude-json")
        self.assertEqual(json.loads(text)["h"], {"type": "http", "url": "https://h/mcp",
                                                 "headers": {"A": "b", "X-K": "${KVAR}", "Authorization": "Bearer ${MYTOK}"}})
        self.assertEqual(notes, [])

    def test_round_trip_keeps_references_and_reports_the_loss_of_values(self):
        server = {"command": "run", "args": ["--x"], "env": {"KEY": "${KEY}"}}
        text, _, notes = m.mcp_convert("s", server, "claude-json", "codex-toml")
        self.assertEqual(notes, [])
        table = {"command": "run", "args": ["--x"], "env_vars": ["KEY"]}
        back, _, _ = m.mcp_convert("s", table, "codex-toml", "claude-json")
        self.assertEqual(json.loads(back)["s"], {"type": "stdio", "command": "run", "args": ["--x"], "env": {"KEY": "${KEY}"}})
        http_back, _, _ = m.mcp_convert("h", {"url": "https://x", "bearer_token_env_var": "T"}, "codex-toml", "claude-json")
        text, _, _ = m.mcp_convert("h", json.loads(http_back)["h"], "claude-json", "codex-toml")
        self.assertIn('bearer_token_env_var = "T"', text)

    def test_plain_values_of_environment_variables_are_never_written_to_the_codex_form(self):
        text, _, _ = m.mcp_convert("s", {"command": "x", "env": {"A": "plain-value-123"}}, "claude-json", "codex-toml")
        self.assertNotIn("plain-value-123", text)

    def test_same_dialect(self):
        text, extension, _ = m.mcp_convert("same", self.STDIO, "claude-json", "claude-json")
        self.assertEqual(extension, ".json")
        self.assertEqual(json.loads(text)["same"]["command"], "npx")
        text, extension, _ = m.mcp_convert("same", {"command": "x"}, "codex-toml", "codex-toml")
        self.assertEqual((extension, text), (".toml", '[mcp_servers.same]\ncommand = "x"\n'))

    def test_entry_without_command_or_url_is_refused(self):
        with self.assertRaises(m.Fail):
            m.mcp_convert("x", {}, "claude-json", "codex-toml")

    def test_boolean_timeout_is_not_a_number(self):
        text, _, notes = m.mcp_convert("x", {"command": "c", "timeout": True}, "claude-json", "codex-toml")
        self.assertNotIn("tool_timeout_sec", text)

    def test_input_is_not_modified(self):
        server = json.loads(json.dumps(self.HTTP))
        m.mcp_convert("db", server, "claude-json", "codex-toml")
        self.assertEqual(server, self.HTTP)


class HooksConversion(unittest.TestCase):
    VALUE = {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo"}, {"type": "http", "url": "u"}]}],
             "TeammateIdle": [{"hooks": [{"type": "command", "command": "t"}]}],
             "Stop": [{"hooks": [{"type": "http", "url": "u"}]}]}

    def convert(self, value=None, events=("PreToolUse", "Stop"), handlers=("command", "mcp_tool")):
        text, notes = m.hooks_convert(self.VALUE if value is None else value, list(events), list(handlers))
        return json.loads(text)["hooks"], notes

    def test_events_without_a_counterpart_are_reported(self):
        kept, notes = self.convert()
        self.assertNotIn("TeammateIdle", kept)
        self.assertIn("event TeammateIdle has no counterpart in the target", notes)

    def test_handler_types_without_a_counterpart_are_reported(self):
        kept, notes = self.convert()
        self.assertEqual(kept["PreToolUse"], [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo"}]}])
        self.assertIn("1 handler(s) under PreToolUse use a type the target does not run", notes)
        self.assertIn("1 handler(s) under Stop use a type the target does not run", notes)

    def test_group_with_only_unusable_handlers_is_dropped_but_reported(self):
        kept, notes = self.convert()
        self.assertNotIn("Stop", kept)
        self.assertTrue(any("under Stop" in n for n in notes))

    def test_handler_without_type_counts_as_command(self):
        kept, notes = self.convert({"Stop": [{"hooks": [{"command": "x"}]}]}, handlers=("command",))
        self.assertEqual(kept, {"Stop": [{"hooks": [{"command": "x"}]}]})
        self.assertFalse(any("handler" in n for n in notes))

    def test_matcher_reminder_is_always_present(self):
        for value in (None, {}, {"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]}):
            _, notes = self.convert(value if value is not None else None)
            self.assertTrue(any("matcher" in n for n in notes))
        _, notes = m.hooks_convert(None, [], [])
        self.assertTrue(any("matcher" in n for n in notes))

    def test_everything_is_accounted_for(self):
        kept, notes = self.convert(events=("PreToolUse", "Stop", "TeammateIdle"), handlers=("command", "http"))
        self.assertEqual(set(kept), {"PreToolUse", "Stop", "TeammateIdle"})
        self.assertEqual([n for n in notes if "matcher" not in n], [])

    def test_output_is_valid_json_with_a_trailing_newline(self):
        text, _ = m.hooks_convert(self.VALUE, ["PreToolUse"], ["command"])
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(list(json.loads(text)), ["hooks"])

    def test_input_is_not_modified(self):
        value = json.loads(json.dumps(self.VALUE))
        m.hooks_convert(value, ["PreToolUse"], ["command"])
        self.assertEqual(value, self.VALUE)

    def test_malformed_event_values_are_reported_not_dropped_silently(self):
        for value in ("junk", {"a": 1}, [None], [{"hooks": "x"}], [{"matcher": "x"}]):
            with self.subTest(value=value):
                kept, notes = self.convert({"Stop": value})
                self.assertNotIn("Stop", kept)
                self.assertTrue(any("Stop" in n for n in notes), "an event that cannot be converted must be mentioned: %r" % (notes,))


def make_dir_link(link, target):
    """Create a directory symbolic link or, on Windows, a junction. Skips the test when the platform refuses both."""
    try:
        os.symlink(str(target), str(link), target_is_directory=True)
        return
    except (OSError, NotImplementedError, AttributeError):
        pass
    if os.name == "nt":
        proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        if proc.returncode == 0:
            return
    raise unittest.SkipTest("directory links cannot be created on this platform")


class PathSafety(unittest.TestCase):
    ATTACKS = ["../x", "a/../../x", "..", "..\\x", "a\\..\\b", "/etc/passwd", "\\windows\\x", "C:/Windows/x", "C:\\Windows\\x", "C:x", "c:",
               "\\\\server\\share\\x", "//server/share/x", "\\\\?\\C:\\x", "NUL", "nul", "con.txt", "COM1", "lpt1.log", "PRN", "AUX.md",
               "file.txt:stream", "file.txt::$DATA", "a/b:c", "dir/file.txt:Zone.Identifier", "x" * 201, "a/" + "y" * 250, "trailing.", "trailing ",
               " leading", "a\x00b", "a\nb", "a|b", "a?b", "a*b", "", "/", "//", "a//b", "./x", "a/./b"]

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="migrator-test-")).resolve()
        self.addCleanup(shutil.rmtree, str(self.base), True)
        self.root = self.base / "root"
        self.root.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()

    def test_every_attack_is_rejected_by_safe_parts(self):
        for rel in self.ATTACKS:
            with self.subTest(rel=rel[:30]), self.assertRaises(m.Fail):
                m.safe_parts(rel)

    def test_nothing_that_survives_safe_parts_can_leave_the_root(self):
        for rel in self.ATTACKS + ["ok/file.md", "a.b/c", ".hidden/x"]:
            try:
                parts = m.safe_parts(rel)
            except m.Fail:
                continue
            dest = m.confine(str(self.root), parts)
            self.assertTrue(m.within(dest, str(self.root)), rel)

    def test_superscript_and_console_device_names_are_rejected(self):
        # Windows documents COM and LPT followed by a superscript 1, 2 or 3, and CONIN$ and CONOUT$, as reserved.
        names = [prefix + chr(code) for prefix in ("COM", "LPT") for code in (0xB9, 0xB2, 0xB3)]
        names += ["CONIN$", "CONOUT$", "conout$.txt"]
        for name in names:
            with self.subTest(name=ascii(name)), self.assertRaises(m.Fail):
                m.safe_parts(name)

    def test_plain_paths_are_accepted_everywhere(self):
        for rel, parts in (("a/b/c.md", ["a", "b", "c.md"]), ("x", ["x"]), ("dir.d/file.tar.gz", ["dir.d", "file.tar.gz"]),
                           ("caf" + chr(0xE9) + "/" + chr(0x4E2D) + ".md", ["caf" + chr(0xE9), chr(0x4E2D) + ".md"])):
            self.assertEqual(m.safe_parts(rel), parts)

    def test_component_length_cap_is_in_bytes(self):
        m.safe_parts("a" * 200)
        with self.assertRaises(m.Fail):
            m.safe_parts("a" * 201)
        m.safe_parts(chr(0xE9) * 100)
        with self.assertRaises(m.Fail):
            m.safe_parts(chr(0xE9) * 101)
        with self.assertRaises(m.Fail):
            m.safe_parts(chr(0x4E2D) * 67)

    def test_confine_inside_the_root(self):
        dest = m.confine(str(self.root), ["a", "b", "c.txt"])
        self.assertEqual(Path(dest), self.root / "a" / "b" / "c.txt")
        self.assertFalse((self.root / "a").exists())

    def test_confine_does_not_create_anything(self):
        m.confine(str(self.root), ["new", "deep", "f"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_confine_refuses_parent_and_absolute_parts_even_without_safe_parts(self):
        for parts in (["..", "x"], ["a", "..", "..", "x"], [str(self.outside), "x"], [str(self.outside / "x")]):
            with self.subTest(parts=parts[:2]), self.assertRaises(m.Fail):
                m.confine(str(self.root), parts)

    def test_confine_refuses_a_destination_that_is_the_parent(self):
        with self.assertRaises(m.Fail):
            m.confine(str(self.root), [".."])

    def test_confine_refuses_a_file_where_a_folder_is_needed(self):
        helpers.put(self.root / "f", "x")
        with self.assertRaises(m.Fail) as ctx:
            m.confine(str(self.root), ["f", "g"])
        self.assertIn("a file is where a folder is needed", str(ctx.exception))

    def test_confine_refuses_to_cross_a_directory_link(self):
        make_dir_link(self.root / "link", self.outside)
        with self.assertRaises(m.Fail) as ctx:
            m.confine(str(self.root), ["link", "x.txt"])
        self.assertIn("cross a link", str(ctx.exception))
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_confine_refuses_a_link_deeper_in_the_path(self):
        (self.root / "a").mkdir()
        make_dir_link(self.root / "a" / "link", self.outside)
        with self.assertRaises(m.Fail):
            m.confine(str(self.root), ["a", "link", "b", "x.txt"])

    def test_confine_refuses_a_final_component_that_is_a_link(self):
        make_dir_link(self.root / "link", self.outside)
        with self.assertRaises(m.Fail):
            m.confine(str(self.root), ["link"])
        target = helpers.put(self.outside / "t.txt", "x")
        try:
            os.symlink(str(target), str(self.root / "f.txt"))
        except (OSError, NotImplementedError, AttributeError) as exc:
            self.skipTest("file symbolic links are not available: %s" % exc)
        with self.assertRaises(m.Fail):
            m.confine(str(self.root), ["f.txt"])

    def test_confine_follows_a_root_that_is_itself_a_link(self):
        make_dir_link(self.base / "rootlink", self.root)
        dest = m.confine(str(self.base / "rootlink"), ["a", "f.txt"])
        self.assertTrue(m.within(dest, str(self.root)))


class StagingNames(unittest.TestCase):
    def test_prefix_is_the_item_id(self):
        self.assertEqual(m.staging_name({"id": "i00001", "name": "helper", "origin": "agents/helper.md"}), "i00001-helper")

    def test_falls_back_to_the_origin_tail(self):
        self.assertEqual(m.staging_name({"id": "i3", "origin": "dir/f.md"}), "i3-f.md")
        self.assertEqual(m.staging_name({"id": "i3", "name": "", "origin": "dir/f.md"}), "i3-f.md")
        self.assertEqual(m.staging_name({"id": "i3", "name": None, "origin": "only"}), "i3-only")

    def test_unsafe_characters_are_replaced(self):
        name = m.staging_name({"id": "i1", "name": "a b/c\\d:e*f?g" + chr(0xE9), "origin": "x"})
        self.assertEqual(name, "i1-a_b_c_d_e_f_g_")
        self.assertRegex(name, r"^[A-Za-z0-9._-]+$")

    def test_dots_only_names_become_a_placeholder(self):
        for name in ("..", ".", "...", ""):
            self.assertEqual(m.staging_name({"id": "i2", "name": name, "origin": "dir/..."}), "i2-item")

    def test_leading_and_trailing_dots_are_removed(self):
        self.assertEqual(m.staging_name({"id": "i1", "name": ".hidden.", "origin": "x"}), "i1-hidden")

    def test_length_is_capped(self):
        name = m.staging_name({"id": "i1", "name": "n" * 500, "origin": "x"})
        self.assertEqual(len(name), len("i1-") + 80)

    def test_result_is_a_valid_single_path_component(self):
        for raw in ("../../etc/passwd", "C:\\x", "CON", "a" * 300, chr(0x202E) + "gpj.exe", "pointer/~0/~1"):
            name = m.staging_name({"id": "i00009", "name": raw, "origin": "x"})
            self.assertEqual(m.safe_parts(name)[0], name, raw)

    def test_distinct_ids_give_distinct_names_for_the_same_origin(self):
        a = m.staging_name({"id": "i1", "name": "same", "origin": "x"})
        b = m.staging_name({"id": "i2", "name": "same", "origin": "x"})
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()
