"""The shipped harness adapters and the rejection of malformed ones."""
import copy
import json
import os
import re
import unittest
import urllib.parse
from unittest import mock

import helpers

m = helpers.load_module()
ADAPTER_DIR = helpers.SCRIPT.parent.parent / "assets" / "adapters"
FILES = sorted(ADAPTER_DIR.glob("*.json"))
RAW = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in FILES}
LOADED = m.load_adapters()
ACTIONS = {"pack", "exclude", "non-transferable", "session", "itemise"}
SCOPES = {"user", "project", "local"}
FORMATS = {"json", "toml"}
IDS = ["claude-code", "claude-science", "codex", "generic"]


class ShippedAdapters(unittest.TestCase):
    def test_the_four_adapters_are_present(self):
        self.assertEqual(sorted(RAW), IDS)
        self.assertEqual(sorted(LOADED), IDS)

    def test_ids_equal_file_names_and_schema_is_one(self):
        for path in FILES:
            data = RAW[path.stem]
            self.assertEqual(data["id"], path.stem)
            self.assertIs(type(data["schema"]), int, path.name)
            self.assertEqual(data["schema"], 1, path.name)

    def test_files_are_plain_utf8_json(self):
        for path in FILES:
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), path.name)
            raw.decode("utf-8")
            self.assertNotIn(b"\r", raw, path.name)

    def test_required_descriptive_fields(self):
        for name, data in RAW.items():
            for field in ("name", "status", "checked"):
                self.assertTrue(isinstance(data.get(field), str) and data[field].strip(), (name, field))
            self.assertRegex(data["checked"], r"^\d{4}-\d{2}-\d{2}$", name)
            for field in ("roots", "rules", "formats"):
                self.assertIn(field, data, (name, field))

    def test_documentation_links_use_https(self):
        for name, data in RAW.items():
            links = data.get("documentation")
            self.assertTrue(isinstance(links, list) and links, name)
            for link in links:
                parts = urllib.parse.urlsplit(link)
                self.assertEqual(parts.scheme, "https", (name, link))
                self.assertTrue(parts.netloc and not re.search(r"\s", link), (name, link))
            self.assertEqual(len(links), len(set(links)), name)

    def test_every_rule_pattern_compiles_and_loads(self):
        for name, data in RAW.items():
            for group, rules in data["rules"].items():
                for rule in rules:
                    with self.subTest(adapter=name, group=group, match=rule["match"]):
                        self.assertIsInstance(rule["match"], str)
                        re.compile(m.glob_re(rule["match"]).pattern)
                        self.assertTrue(rule["match"].isascii())
        for name, adapter in LOADED.items():
            for rules in adapter["rules"].values():
                for rule in rules:
                    self.assertTrue(hasattr(rule["_rx"], "match"), name)

    def test_rule_fields(self):
        for name, data in RAW.items():
            for group, rules in data["rules"].items():
                for rule in rules:
                    where = "%s/%s/%s" % (name, group, rule["match"])
                    self.assertIn(rule["action"], ACTIONS, where)
                    self.assertTrue(isinstance(rule["category"], str) and rule["category"], where)
                    if "tree" in rule:
                        self.assertIs(rule["tree"], True, where)
                        self.assertFalse(rule["match"].endswith("/**"), where)
                    for field in ("strip", "group_depth", "key_depth"):
                        if field in rule:
                            self.assertIs(type(rule[field]), int, where)
                            self.assertGreaterEqual(rule[field], 0, where)
                    if rule["action"] in ("exclude", "non-transferable"):
                        self.assertTrue(rule.get("reason"), where)
                    if rule["action"] == "non-transferable":
                        self.assertTrue(rule.get("user_action"), where)
                    if rule["action"] == "itemise":
                        self.assertIn(rule.get("fields"), data.get("fields", {}), where)
                    if rule.get("role"):
                        self.assertIsInstance(rule["role"], str, where)

    def test_pattern_strip_depth_fits_the_pattern(self):
        for name, data in RAW.items():
            for group, rules in data["rules"].items():
                for rule in rules:
                    depth = len([p for p in rule["match"].split("/") if not p.startswith("**")])
                    if rule.get("strip"):
                        self.assertLessEqual(rule["strip"], depth, (name, group, rule["match"]))
                    if rule.get("group_depth"):
                        self.assertLessEqual(rule["group_depth"], depth, (name, group, rule["match"]))
                        self.assertEqual(rule["category"], "skill", (name, rule["match"]))

    def test_roots_and_their_rule_groups(self):
        for name, data in RAW.items():
            ids = [r["id"] for r in data["roots"]]
            self.assertEqual(len(ids), len(set(ids)), name)
            for root in data["roots"]:
                self.assertIn(root["rules"], data["rules"], (name, root["id"]))
                self.assertIn(root["scope"], SCOPES, name)
                self.assertTrue(root["default"].startswith("~"), (name, root["id"]))
                self.assertTrue(all(isinstance(v, str) and v for v in root.get("env", [])), name)
                if root.get("file"):
                    self.assertTrue(root.get("optional") or root.get("env_join") is not None, name)
                    base = root["default"].rsplit("/", 1)[-1]
                    rules = LOADED[name]["rules"][root["rules"]]
                    self.assertIsNotNone(m.classify(base, rules, False), (name, base))
            if "project" in data:
                self.assertIn(data["project"]["rules"], data["rules"], name)
                self.assertTrue(all(isinstance(n, str) for n in data["project"].get("dirs", []) + data["project"].get("files", [])))
            for group in data["rules"]:
                used = [r for r in data["roots"] if r["rules"] == group] + ([data["project"]] if data.get("project", {}).get("rules") == group else [])
                self.assertTrue(used, "%s: rule group %s is not used by any root or by the project section" % (name, group))

    def test_every_root_referenced_by_places_sessions_and_guards_exists(self):
        for name, data in RAW.items():
            ids = {r["id"] for r in data["roots"]}
            for category, scopes in data.get("places", {}).items():
                self.assertTrue(set(scopes) <= {"user", "project"}, (name, category))
                for scope, place in scopes.items():
                    where = (name, category, scope)
                    if scope == "user":
                        self.assertIn(place.get("root"), ids, where)
                        self.assertFalse(next(r for r in data["roots"] if r["id"] == place["root"]).get("file"), where)
                    else:
                        self.assertNotIn("root", place, where)
                    self.assertTrue(any(k in place for k in ("dir", "file", "names")), where)
            sessions = data.get("sessions")
            if sessions:
                self.assertIn(sessions["root"], ids, name)
                self.assertEqual(sessions["format"], data["formats"].get("session"), name)
                self.assertIs(type(sessions["key_max"]), int, name)
            for key in data.get("guards", {}):
                self.assertTrue(key in ids or key == "project", (name, key))
                if key == "project":
                    self.assertIn("project", data, name)
            for key, rules in data.get("guards", {}).items():
                for rule in rules:
                    self.assertTrue("path" in rule or "pointers" in rule, (name, key, rule))
                    if rule.get("dir"):
                        self.assertIn("path", rule, (name, key))
                    for ptr in rule.get("pointers", []):
                        self.assertTrue(ptr.startswith("/"), (name, ptr))

    def test_user_and_project_guards_cover_the_same_places(self):
        for name, data in RAW.items():
            guards = data.get("guards", {})
            for category, scopes in data.get("places", {}).items():
                if not {"user", "project"} <= set(scopes) or "dir" not in scopes["user"]:
                    continue
                user = {r["path"] for r in guards.get(scopes["user"]["root"], []) if r.get("dir")}
                project = {r["path"] for r in guards.get("project", []) if r.get("dir")}
                self.assertEqual(scopes["user"]["dir"] in user, scopes["project"]["dir"] in project,
                                 "%s: %s is guarded at one level only" % (name, category))

    def test_runnable_places_are_guarded(self):
        for name, data in RAW.items():
            for category in ("skill", "command", "agent", "rules", "workflow"):
                for scope, place in data.get("places", {}).get(category, {}).items():
                    key = place["root"] if scope == "user" else "project"
                    paths = {r["path"] for r in data["guards"][key] if r.get("dir")}
                    self.assertIn(place["dir"], paths, "%s: %s at %s level" % (name, category, scope))

    def test_fields_sections(self):
        for name, data in RAW.items():
            for key, spec in data.get("fields", {}).items():
                self.assertIn(spec["format"], FORMATS, (name, key))
                if spec["format"] == "toml":
                    self.assertTrue(data.get("needs_toml"), name)
                for field, rule in spec.get("keys", {}).items():
                    self.assertIn(rule["action"], ACTIONS - {"session", "itemise"}, (name, field))
                    self.assertTrue(rule.get("category"), (name, field))
                    if rule["action"] in ("exclude", "non-transferable"):
                        self.assertTrue(rule.get("reason"), (name, field))
                    for sub in rule.get("nested", {}).values():
                        self.assertIn(sub["action"], ACTIONS, (name, field))
                default = spec.get("default")
                if default:
                    self.assertIn(default["action"], ACTIONS)
                    self.assertTrue(default.get("reason"))

    def test_agent_places_match_the_declared_agent_format(self):
        for name, data in RAW.items():
            for scope, place in data.get("places", {}).get("agent", {}).items():
                self.assertEqual(place["format"], data["formats"]["agent"], (name, scope))
                self.assertTrue(place["extension"].startswith("."), (name, scope))

    def test_instruction_roles_used_by_rules_have_a_place_name(self):
        for name, data in RAW.items():
            names = data.get("places", {}).get("instructions", {}).get("project", {}).get("names")
            if not names:
                continue
            for rule in data["rules"].get("project", []):
                if rule["category"] == "instructions" and rule.get("role"):
                    self.assertIn(rule["role"], names, (name, rule["match"]))

    def test_conversion_targets_are_places(self):
        for name, data in RAW.items():
            for source, wanted in data.get("convert", {}).items():
                self.assertIn(wanted, data["places"], (name, source))

    def test_hook_and_frontmatter_lists(self):
        for name, data in RAW.items():
            for field in ("hook_events", "hook_handlers", "skill_frontmatter"):
                if field in data:
                    self.assertTrue(data[field] and all(isinstance(v, str) for v in data[field]), (name, field))
                    self.assertEqual(len(data[field]), len(set(data[field])), (name, field))
            if "skill_frontmatter" in data:
                self.assertTrue({"name", "description"} <= set(data["skill_frontmatter"]), name)
            self.assertEqual("hook_events" in data, "hook_handlers" in data, name)

    def test_managed_platforms_and_text_lists(self):
        for name, data in RAW.items():
            self.assertTrue(set(data.get("managed", {})) <= {"win32", "linux", "darwin"}, name)
            for field in ("notices", "notes"):
                self.assertTrue(all(isinstance(v, str) and v for v in data.get(field, [])), (name, field))
            for key, text in data.get("manual", {}).items():
                self.assertTrue(isinstance(text, str) and text, (name, key))

    def test_source_and_target_roles(self):
        self.assertTrue(all(RAW[n].get("rules") for n in IDS))
        self.assertEqual([n for n in IDS if RAW[n].get("places")], ["claude-code", "codex", "generic"])
        self.assertEqual(RAW["claude-code"]["formats"]["agent"], "claude-md")
        self.assertEqual(RAW["codex"]["formats"]["agent"], "codex-toml")
        self.assertEqual(RAW["codex"]["formats"]["mcp"], "codex-toml")
        self.assertEqual(RAW["claude-code"]["formats"]["mcp"], "claude-json")

    def test_adapters_that_read_toml_declare_it(self):
        self.assertTrue(RAW["codex"].get("needs_toml"))

    def test_classification_of_typical_origins(self):
        cc = LOADED["claude-code"]["rules"]["home"]
        expect = {("CLAUDE.md", False): ("pack", "instructions"), ("skills/a/SKILL.md", False): ("pack", "skill"),
                  ("agents/a.md", False): ("pack", "agent"), ("commands/c.md", False): ("pack", "command"),
                  ("projects/-p/s.jsonl", False): ("session", "session"), (".credentials.json", False): ("non-transferable", "credentials"),
                  ("settings.json", False): ("itemise", "settings"), ("cache", True): ("exclude", "runtime"),
                  ("plugins", True): ("non-transferable", "plugin-data"), ("projects/-p/memory/MEMORY.md", False): ("pack", "memory")}
        for (origin, is_dir), (action, category) in expect.items():
            rule = m.classify(origin, cc, is_dir)
            self.assertIsNotNone(rule, origin)
            self.assertEqual((rule["action"], rule["category"]), (action, category), origin)
        self.assertIsNone(m.classify("odd/thing.txt", cc, False))
        cx = LOADED["codex"]["rules"]["home"]
        for origin, is_dir, action, category in (("AGENTS.md", False, "pack", "instructions"), ("config.toml", False, "itemise", "settings"),
                                                  ("auth.json", False, "non-transferable", "credentials"), ("sessions", True, "session", "session"),
                                                  ("skills/.system", True, "exclude", "runtime"), ("agents/a.toml", False, "pack", "agent")):
            rule = m.classify(origin, cx, is_dir)
            self.assertEqual((rule["action"], rule["category"]), (action, category), origin)
        self.assertIsNone(m.classify("odd.bin", cx, False))

    def test_a_skill_rule_gives_group_and_relative_path(self):
        rule = m.classify("skills/notes/references/how.md", LOADED["claude-code"]["rules"]["home"], False)
        parts = "skills/notes/references/how.md".split("/")
        self.assertEqual("/".join(parts[:rule["group_depth"]]), "skills/notes")
        self.assertEqual("/".join(parts[rule["strip"]:]), "references/how.md")


class AdapterCommand(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        _, cls.out = cls.sb.run("adapters")

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def test_lists_all_four(self):
        for adapter_id in IDS:
            self.assertRegex(self.out, r"(?m)^%s\s" % re.escape(adapter_id))

    def test_roles_are_shown(self):
        lines = {line.split()[0]: line for line in self.out.splitlines() if line and not line.startswith(" ")}
        self.assertIn("source and target", lines["claude-code"])
        self.assertIn("source and target", lines["codex"])
        self.assertIn("source and target", lines["generic"])
        self.assertTrue(lines["claude-science"].rstrip().endswith("source]"))

    def test_roots_resolve_inside_the_sandbox_home(self):
        roots = [line for line in self.out.splitlines() if line.startswith("    root ")]
        self.assertEqual(len(roots), sum(len(RAW[n]["roots"]) for n in IDS))
        for line in roots:
            self.assertIn(str(self.sb.home), line)
            self.assertIn("(default, absent)", line)

    def test_roots_follow_the_harness_environment_variable(self):
        relocated = self.sb.work / "elsewhere"
        self.sb.env["CODEX_HOME"] = str(relocated)
        self.addCleanup(self.sb.env.pop, "CODEX_HOME", None)
        _, out = self.sb.run("adapters")
        line = next(l for l in out.splitlines() if l.startswith("    root user") and str(relocated) in l)
        self.assertIn("environment variable CODEX_HOME", line)


class MalformedAdapters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def folder(self, name, mutate=None, text=None):
        """A temporary adapter folder holding a mutated copy of the generic adapter."""
        folder = self.sb.work / name
        folder.mkdir()
        data = copy.deepcopy(RAW["generic"])
        if mutate:
            mutate(data)
        helpers.put(folder / "generic.json", text if text is not None else json.dumps(data))
        return folder

    def refused(self, folder):
        code, out = self.sb.run("adapters", "--adapters", folder, ok=None)
        self.assertEqual(code, 1, out)
        self.assertNotIn("Traceback", out)
        self.assertIn("migrator:", out)
        return out

    def test_unmodified_copy_is_accepted(self):
        folder = self.folder("ok")
        _, out = self.sb.run("adapters", "--adapters", folder)
        self.assertIn("generic", out)

    def test_missing_id(self):
        out = self.refused(self.folder("noid", lambda d: d.pop("id")))
        self.assertIn("schema 1", out)

    def test_bad_schema_numbers(self):
        for n, value in enumerate((2, 0, "1", None, [1], True)):
            with self.subTest(value=value):
                self.refused(self.folder("schema%d" % n, lambda d, v=value: d.update(schema=v)))

    def test_missing_schema(self):
        self.refused(self.folder("noschema", lambda d: d.pop("schema")))

    def test_unknown_rule_action(self):
        def mutate(data):
            data["rules"]["agents-home"][0]["action"] = "teleport"
        self.refused(self.folder("action", mutate))

    def test_rule_without_category(self):
        def mutate(data):
            del data["rules"]["agents-home"][0]["category"]
        self.refused(self.folder("nocat", mutate))

    def test_rule_without_match_pattern(self):
        def mutate(data):
            del data["rules"]["agents-home"][0]["match"]
        self.refused(self.folder("nomatch", mutate))

    def test_root_naming_an_unknown_rule_group(self):
        def mutate(data):
            data["roots"][0]["rules"] = "no-such-group"
        self.refused(self.folder("group", mutate))

    def test_not_json_and_not_an_object(self):
        out = self.refused(self.folder("notjson", text="{not json"))
        self.assertIn("cannot read JSON", out)
        self.refused(self.folder("list", text="[]"))

    def test_empty_and_missing_folders(self):
        empty = self.sb.work / "empty"
        empty.mkdir()
        self.assertIn("no adapter files", self.refused(empty))
        self.assertIn("not found", self.refused(self.sb.work / "absent"))

    def test_malformed_adapter_also_stops_inventory(self):
        folder = self.folder("inv", lambda d: d.pop("id"))
        code, out = self.sb.run("inventory", "--harness", "generic", "--adapters", folder, "--out", self.sb.work / "inv.json", ok=None)
        self.assertEqual(code, 1)
        self.assertFalse((self.sb.work / "inv.json").exists())

    def test_unknown_harness_is_refused_with_the_available_ids(self):
        code, out = self.sb.run("inventory", "--harness", "nope", "--out", self.sb.work / "x.json", ok=False)
        self.assertEqual(code, 1)
        for adapter_id in IDS:
            self.assertIn(adapter_id, out)


class RootResolution(unittest.TestCase):
    def test_precedence_and_expansion(self):
        spec = {"id": "user", "default": "~/.tool", "env": ["MIGRATOR_TEST_HOME_A", "MIGRATOR_TEST_HOME_B"]}
        clean = {k: v for k, v in os.environ.items() if not k.startswith("MIGRATOR_TEST_")}
        with mock.patch.dict(os.environ, clean, clear=True):
            path, how = m.resolve_root(spec)
            self.assertEqual(how, "default")
            self.assertTrue(path.endswith(".tool"))
            os.environ["MIGRATOR_TEST_HOME_B"] = os.path.join(os.getcwd(), "b")
            self.assertEqual(m.resolve_root(spec), (os.path.join(os.getcwd(), "b"), "environment variable MIGRATOR_TEST_HOME_B"))
            os.environ["MIGRATOR_TEST_HOME_A"] = os.path.join(os.getcwd(), "a")
            self.assertEqual(m.resolve_root(spec)[1], "environment variable MIGRATOR_TEST_HOME_A")
            override = os.path.join(os.getcwd(), "c")
            self.assertEqual(m.resolve_root(spec, override), (override, "command line"))

    def test_env_join_and_xdg(self):
        base = os.path.join(os.getcwd(), "base")
        spec = {"id": "g", "default": "~/.g.json", "env": ["MIGRATOR_TEST_J"], "env_join": ".g.json", "xdg": "tool"}
        with mock.patch.dict(os.environ, {"MIGRATOR_TEST_J": base}):
            self.assertEqual(m.resolve_root(spec)[0], os.path.join(base, ".g.json"))
        env = {k: v for k, v in os.environ.items() if k != "MIGRATOR_TEST_J"}
        env["XDG_CONFIG_HOME"] = base
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(m.resolve_root(spec), (os.path.join(base, "tool"), "environment variable XDG_CONFIG_HOME"))


if __name__ == "__main__":
    unittest.main()
