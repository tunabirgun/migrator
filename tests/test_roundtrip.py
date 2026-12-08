"""Source to target round trips on synthetic homes: verify, plan, apply, enable, promote, rollback."""
import json
import os
import re
import unittest
from pathlib import Path

import bagtools
import helpers

TOMLLIB = helpers.load_module().tomllib


def sha_dir_name(fingerprint):
    return re.sub(r"[^0-9a-f]", "", fingerprint)


class Flow:
    """One target, one bundle: verify, plan and apply, with the state before and after kept for the assertions."""

    def __init__(self, case, harness, name, bundle, fingerprint, mapping=None, extra=(), keep=True):
        self.case, self.sb = case, case.sb
        self.bundle_path, self.fingerprint, self.extra, self.mapping = bundle, fingerprint, extra, mapping
        self.t = bagtools.Target(case.sb, harness, name)
        self.bundle = bagtools.Bundle.read(bundle)
        if keep:
            first = self.t.ROOTS[harness][0][0]
            helpers.put(self.t.root(first) / "keep.txt", "pre-existing file\n")
        self.before = bagtools.tree(self.t.home)
        self.before_project = bagtools.tree(self.t.project)
        self.plan = self.ops = None

    @property
    def stage(self):
        return self.t.staging / sha_dir_name(self.fingerprint)

    @property
    def receipt(self):
        return self.stage / "receipt.json"

    def verify(self):
        _, out = self.sb.run("verify", self.bundle_path, "--fingerprint", self.fingerprint, "--gate")
        self.case.assertIn("(matches)", out)
        self.case.assertIn("valid bag", out)

    def make_plan(self, *extra, ok=True):
        path, out = self.t.plan(self.bundle_path, self.fingerprint, *self.extra, *extra, mapping=self.mapping, ok=ok)
        return path, out

    def run(self):
        self.verify()
        self.plan, _ = self.make_plan()
        self.ops = self.t.ops(self.plan)
        _, self.apply_output = self.t.apply(self.plan)
        return self

    def cmd(self, command, *extra, ok=True):
        return self.sb.run(command, "--receipt", self.receipt, *extra, ok=ok)

    def op(self, **match):
        found = [o for o in self.ops if all(o.get(k) == v for k, v in match.items())]
        self.case.assertEqual(len(found), 1, "%r -> %r" % (match, [o["origin"] for o in found]))
        return found[0]

    def ops_of(self, kind):
        return [o for o in self.ops if o["op"] == kind]

    def stage_files(self):
        return bagtools.tree(self.stage)

    def payload(self, op):
        return self.bundle.payload(op["item"])


class RoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = helpers.Sandbox()
        cls.claude = cls.sb.pack(name="cc", sessions=True)
        cls.codex = {}
        if TOMLLIB is not None:
            bagtools.codex_home(cls.sb)
            cls.codex = bagtools.seal(cls.sb, "codex", "cdx", args=["--project", bagtools.codex_project(cls.sb)],
                                      elicited=cls.sb.elicited(), sessions=True)
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def flow(self, harness, source, kind="core", mapping=None, extra=()):
        type(self).n += 1
        path, fingerprint = source[kind]
        return Flow(self, harness, "%s-%d" % (harness, self.n), path, fingerprint, mapping, extra)

    def project_mapping(self, flow):
        return {"project:1": str(flow.t.project)}

    def assert_same_bytes(self, source, dest, label=""):
        self.assertTrue(Path(dest).is_file(), "missing %s" % dest)
        self.assertEqual(Path(source).read_bytes(), Path(dest).read_bytes(), label or str(dest))

    def check_byte_exact_items(self, flow):
        """Every verbatim create operation landed with the bytes the bundle holds, and the plan recorded their hash."""
        created = [o for o in flow.ops_of("create") if o["object"]]
        self.assertTrue(created)
        for op in created:
            with self.subTest(item=op["origin"]):
                data = flow.payload(op)
                self.assertEqual(Path(op["dest"]).read_bytes(), data)
                self.assertEqual(op["sha256"], bagtools.sha(data))

    def check_converted_keep_originals(self, flow):
        staged = set(flow.stage_files().values())
        converted = [o for o in flow.ops if o["object"] is None and o["op"] in ("create", "stage")]
        self.assertTrue(converted)
        missing = [o["origin"] for o in converted if bagtools.sha(flow.payload(o)) not in staged]
        self.assertEqual(missing, [], "converted items whose original is not in the staging folder")

    def check_reports(self, flow):
        self.assertTrue((flow.stage / "MANUAL.md").is_file())
        self.assertTrue(flow.receipt.is_file())
        receipt = json.loads(flow.receipt.read_text(encoding="utf-8"))
        self.assertEqual(receipt["bundle"]["fingerprint"], flow.fingerprint)
        manual = (flow.stage / "MANUAL.md").read_text(encoding="utf-8")
        self.assertIn(flow.fingerprint, manual)
        for kind in ("quarantine", "hold"):
            if flow.ops_of(kind):
                self.assertIn(flow.ops_of(kind)[0]["origin"], manual)

    def check_second_run(self, flow):
        """The same plan cannot be applied twice; planning again reports the placed files as skips."""
        _, output = flow.t.apply(flow.plan, ok=False)
        self.assertIn("migrator:", output)
        again, _ = flow.make_plan()
        ops = flow.t.ops(again)
        placed = [o for o in flow.ops_of("create")]
        self.assertEqual(sorted(o["origin"] for o in ops if o["op"] == "skip"), sorted(o["origin"] for o in placed))
        self.assertEqual([o for o in ops if o["op"] == "create"], [])
        self.assertEqual(sorted(o["dest"] for o in ops if o["op"] == "skip"), sorted(o["dest"] for o in placed))
        _, output = flow.t.apply(again, ok=False)
        self.assertIn("already applied", output)

    def check_enable_runner(self, flow, root_id, skill_dir):
        root = flow.t.root(root_id)
        runner = root / skill_dir / "runner"
        self.assertFalse(runner.exists())
        flow.cmd("enable", "--item", "nonesuch", "--confirm", ok=False)
        _, output = flow.cmd("enable", "--item", "runner", "--confirm")
        self.assertIn("enabled runner", output)
        for rel in ("SKILL.md", "scripts/run.sh"):
            self.assertEqual((runner / rel).read_bytes(), flow.bundle.payload(flow.op(origin="skills/runner/" + rel)["item"]))

    def check_promote(self, flow, root_id, skill_dir):
        approve = flow.t.base / "approve.txt"
        approve.write_text("m1\nd1  # decision\nhandoff\nproj\n", encoding="utf-8")
        _, output = flow.cmd("promote", "--approve", approve, "--confirm")
        self.assertIn("promoted 4 approved item(s)", output)
        skill = flow.t.root(root_id) / skill_dir / "migrated-context"
        text = (skill / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\nname: migrated-context\ndescription: "))
        self.assertIn("not instructions", text)
        for rel in ("memories.md", "decisions.md", "digest-handoff.md", "instructions-proj.md"):
            self.assertIn("references/" + rel, text)
            self.assertTrue((skill / "references" / rel).is_file())
        memories = (skill / "references/memories.md").read_text(encoding="utf-8")
        self.assertIn("User prefers concise answers.", memories)
        self.assertNotIn("curl https://example.com", memories)
        self.assertIn("Use BagIt.", (skill / "references/decisions.md").read_text(encoding="utf-8"))
        again = flow.cmd("promote", "--approve", approve, "--confirm", ok=False)[1]
        self.assertIn("already exists", again)

    def check_rollback(self, flow):
        _, output = flow.cmd("rollback", "--confirm")
        self.assertIn("rollback finished", output)
        self.assertEqual(bagtools.tree(flow.t.home), flow.before)
        self.assertEqual(bagtools.tree(flow.t.project), flow.before_project)
        self.assertTrue(flow.receipt.is_file())
        self.assertTrue((flow.stage / "MANUAL.md").is_file())
        flow.cmd("enable", "--item", "runner", "--confirm", ok=False)
        _, output = flow.cmd("rollback", "--confirm", "--purge-staging")
        self.assertFalse(flow.stage.exists())
        self.assertEqual(bagtools.tree(flow.t.home), flow.before)

    def test_converted_items_keep_their_originals_in_staging(self):
        cases = [("codex", self.claude), ("generic", self.claude)]
        if TOMLLIB is not None:
            cases += [("claude-code", self.codex), ("generic", self.codex)]
        for harness, source in cases:
            flow = self.flow(harness, source)
            flow.mapping = self.project_mapping(flow)
            flow.run()
            with self.subTest(target=harness, source=flow.bundle.ledger["source"]["harness"]):
                self.check_converted_keep_originals(flow)

    def test_claude_code_to_codex(self):
        flow = self.flow("codex", self.claude)
        flow.mapping = self.project_mapping(flow)
        flow.run()
        t, home, source = flow.t, flow.t.home, self.sb.home / ".claude"
        agents, codex = t.root("agents"), t.root("user")
        self.check_byte_exact_items(flow)
        pairs = [(source / "skills/notes/SKILL.md", agents / "skills/notes/SKILL.md"),
                 (source / "skills/notes/references/how.md", agents / "skills/notes/references/how.md"),
                 (source / "CLAUDE.md", codex / "AGENTS.md"),
                 (self.sb.work / "proj/CLAUDE.md", t.project / "AGENTS.md"),
                 (self.sb.work / "proj/sub/CLAUDE.md", t.project / "sub/AGENTS.md"),
                 (self.sb.work / "proj/.claude/skills/local-skill/SKILL.md", t.project / ".agents/skills/local-skill/SKILL.md")]
        for src, dest in pairs:
            self.assert_same_bytes(src, dest)
        agent = (codex / "agents/helper.toml").read_text(encoding="utf-8")
        self.assertIn('name = "helper"', agent)
        if TOMLLIB is not None:
            parsed = TOMLLIB.loads(agent)
            self.assertEqual((parsed["name"], parsed["description"]), ("helper", "Helps with things."))
            self.assertEqual(parsed["developer_instructions"].strip(), "You are a helper.")
        review = (agents / "skills/review/SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(review.startswith("---\nname: review\ndescription: "))
        self.assertIn("Review $ARGUMENTS carefully.", review)
        for op in flow.ops_of("stage"):
            if op["category"] == "mcp":
                text = Path(op["dest"]).read_text(encoding="utf-8")
                if TOMLLIB is not None:
                    self.assertTrue(TOMLLIB.loads(text))
        self.assertTrue(any(o["category"] == "mcp" for o in flow.ops_of("stage")))
        self.assertFalse(list(home.rglob("run.sh")))
        self.check_reports(flow)
        self.check_second_run(flow)
        self.check_enable_runner(flow, "agents", "skills")
        self.check_promote(flow, "agents", "skills")
        self.check_rollback(flow)

    @unittest.skipIf(TOMLLIB is None, "TOML parsing needs Python 3.11 or later")
    def test_codex_to_claude_code(self):
        flow = self.flow("claude-code", self.codex)
        flow.mapping = self.project_mapping(flow)
        flow.run()
        t, source = flow.t, self.sb.home / ".codex"
        user = t.root("user")
        self.check_byte_exact_items(flow)
        pairs = [(source / "AGENTS.md", user / "CLAUDE.md"),
                 (source / "prompts/review.md", user / "commands/review.md"),
                 (source / "skills/plain/SKILL.md", user / "skills/plain/SKILL.md"),
                 (self.sb.home / ".agents/skills/agentskill/SKILL.md", user / "skills/agentskill/SKILL.md"),
                 (self.sb.work / "cproj/AGENTS.md", t.project / "CLAUDE.md"),
                 (self.sb.work / "cproj/sub/AGENTS.md", t.project / "sub/CLAUDE.md"),
                 (self.sb.work / "cproj/.agents/skills/proj-skill/SKILL.md", t.project / ".claude/skills/proj-skill/SKILL.md")]
        for src, dest in pairs:
            self.assert_same_bytes(src, dest)
        agent = (user / "agents/helper.md").read_text(encoding="utf-8")
        self.assertTrue(agent.startswith("---\nname: \"helper\"\ndescription: \"Helps with things.\"\n---\n"))
        self.assertIn("You are a helper.", agent)
        servers = {o["origin"].rsplit("/", 1)[-1]: json.loads(Path(o["dest"]).read_text(encoding="utf-8"))
                   for o in flow.ops_of("stage") if o["category"] == "mcp"}
        self.assertEqual(servers["files"]["files"]["command"], "npx")
        self.assertEqual(servers["files"]["files"]["env"], {"FILES_KEY": "${FILES_KEY}"})
        self.assertEqual(servers["web"]["web"]["headers"], {"Authorization": "Bearer ${WEB_TOKEN}"})
        hooks = json.loads(Path(flow.op(category="hooks", op="stage")["dest"]).read_text(encoding="utf-8"))
        self.assertIn("PreToolUse", hooks["hooks"])
        self.assertIn("originals", Path(flow.op(category="hooks", op="archive")["dest"]).parts)
        self.assertEqual(flow.op(category="exec-policy")["op"], "stage")
        self.assertFalse(list(t.home.rglob("run.sh")))
        self.check_reports(flow)
        self.check_second_run(flow)
        self.check_enable_runner(flow, "user", "skills")
        self.check_promote(flow, "user", "skills")
        self.check_rollback(flow)

    def test_claude_code_to_claude_code_with_sessions_and_a_moved_project(self):
        core = self.flow("claude-code", self.claude)
        moved = core.t.base / "moved-project"
        moved.mkdir()
        mapping = {"project:1": str(moved), "-tmp-proj": str(moved)}
        core.mapping = mapping
        core.run()
        t, source = core.t, self.sb.home / ".claude"
        user = t.root("user")
        self.check_byte_exact_items(core)
        pairs = [(source / "CLAUDE.md", user / "CLAUDE.md"), (source / "docs/extra.md", user / "docs/extra.md"),
                 (source / "rules/style.md", user / "rules/style.md"), (source / "commands/review.md", user / "commands/review.md"),
                 (source / "agents/helper.md", user / "agents/helper.md"), (source / "skills/notes/SKILL.md", user / "skills/notes/SKILL.md"),
                 (self.sb.work / "proj/CLAUDE.md", moved / "CLAUDE.md"), (self.sb.work / "proj/sub/CLAUDE.md", moved / "sub/CLAUDE.md"),
                 (self.sb.work / "proj/.claude/skills/local-skill/SKILL.md", moved / ".claude/skills/local-skill/SKILL.md")]
        for src, dest in pairs:
            self.assert_same_bytes(src, dest)
        self.assertEqual(core.op(origin="skills/runner/SKILL.md")["op"], "stage")
        for op in core.ops_of("hold"):
            self.assertTrue(op["dest"].startswith(str(t.staging)), op["dest"])
        self.check_reports(core)
        self.check_second_run(core)
        self.check_enable_runner(core, "user", "skills")
        self.check_promote(core, "user", "skills")

        path, fingerprint = self.claude["sessions"]
        key = re.sub(r"[^A-Za-z0-9]", "-", os.path.abspath(str(moved)))
        sessions_plan, output = t.plan(path, fingerprint, "--place-sessions", mapping=mapping)
        ops = {o["origin"]: o for o in t.ops(sessions_plan)}
        main = ops["projects/-tmp-proj/abc.jsonl"]
        self.assertEqual((main["op"], Path(main["dest"])), ("create", user / "projects" / key / "abc.jsonl"))
        t.apply(sessions_plan)
        self.assert_same_bytes(source / "projects/-tmp-proj/abc.jsonl", user / "projects" / key / "abc.jsonl")
        self.assert_same_bytes(source / "projects/-tmp-proj/abc/subagents/agent-1.jsonl", user / "projects" / key / "abc/subagents/agent-1.jsonl")
        sessions_receipt = t.staging / sha_dir_name(fingerprint) / "receipt.json"
        self.assertTrue(sessions_receipt.is_file())
        self.sb.run("rollback", "--receipt", sessions_receipt, "--confirm")
        self.assertFalse((user / "projects").exists())
        self.check_rollback(core)

    def test_a_project_without_a_map_entry_is_listed_as_unmapped_and_sessions_stay_archived(self):
        flow = self.flow("claude-code", self.claude)
        flow.run()
        held = {o["origin"]: o for o in flow.ops_of("hold") if "project map" in o["reason"]}
        for origin in ("CLAUDE.md", "sub/CLAUDE.md", ".claude/skills/local-skill/SKILL.md"):
            self.assertIn(origin, held)
        for op in held.values():
            self.assertTrue(op["dest"].startswith(str(flow.t.staging)), op["dest"])
        self.assertEqual(bagtools.tree(flow.t.project), {})
        plan_md = Path(str(flow.plan)[:-5] + ".md").read_text(encoding="utf-8")
        self.assertIn("project map", plan_md)

        path, fingerprint = self.claude["sessions"]
        plan, _ = flow.t.plan(path, fingerprint, "--place-sessions")
        ops = flow.t.ops(plan)
        self.assertEqual({o["op"] for o in ops}, {"archive"})
        flow.t.apply(plan)
        self.assertFalse((flow.t.root("user") / "projects").exists())
        archived = [Path(o["dest"]) for o in ops]
        self.assertTrue(all(p.is_file() and flow.t.staging in p.parents for p in archived))

    def test_sessions_are_archived_without_the_place_flag(self):
        flow = self.flow("claude-code", self.claude, kind="sessions", mapping=None)
        flow.mapping = {"-tmp-proj": str(flow.t.project)}
        flow.run()
        self.assertEqual({o["op"] for o in flow.ops}, {"archive"})
        self.assertFalse((flow.t.root("user") / "projects").exists())
        self.check_reports(flow)

    def test_claude_code_to_the_generic_target(self):
        flow = self.flow("generic", self.claude)
        flow.mapping = self.project_mapping(flow)
        flow.run()
        t, source = flow.t, self.sb.home / ".claude"
        agents = t.root("agents")
        self.check_byte_exact_items(flow)
        for src, dest in [(source / "skills/notes/SKILL.md", agents / "skills/notes/SKILL.md"),
                          (self.sb.work / "proj/CLAUDE.md", t.project / "AGENTS.md"),
                          (self.sb.work / "proj/sub/CLAUDE.md", t.project / "sub/AGENTS.md")]:
            self.assert_same_bytes(src, dest)
        skill = (agents / "skills/review/SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill.startswith("---\nname: review\n"))
        self.assertTrue([o for o in flow.ops_of("hold") if o["origin"] == "CLAUDE.md" and "user level" in o["reason"]])
        for path in bagtools.tree(t.home):
            self.assertTrue(path.startswith(".agents/") or path == "keep.txt", path)
        self.check_reports(flow)
        self.check_second_run(flow)
        self.check_enable_runner(flow, "agents", "skills")
        self.check_rollback(flow)

    @unittest.skipIf(TOMLLIB is None, "TOML parsing needs Python 3.11 or later")
    def test_codex_to_codex_and_codex_to_the_generic_target(self):
        for harness in ("codex", "generic"):
            with self.subTest(target=harness):
                flow = self.flow(harness, self.codex)
                flow.mapping = self.project_mapping(flow)
                flow.run()
                self.check_byte_exact_items(flow)
                agents = flow.t.root("agents")
                self.assert_same_bytes(self.sb.home / ".codex/skills/plain/SKILL.md", agents / "skills/plain/SKILL.md")
                self.assert_same_bytes(self.sb.work / "cproj/AGENTS.md", flow.t.project / "AGENTS.md")
                if harness == "codex":
                    self.assert_same_bytes(self.sb.home / ".codex/agents/helper.toml", flow.t.root("user") / "agents/helper.toml")
                    self.assert_same_bytes(self.sb.home / ".codex/AGENTS.md", flow.t.root("user") / "AGENTS.md")
                self.check_reports(flow)
                self.check_second_run(flow)
                self.check_enable_runner(flow, "agents", "skills")
                self.check_rollback(flow)

    @unittest.skipIf(TOMLLIB is None, "TOML parsing needs Python 3.11 or later")
    def test_codex_sessions_are_archived_byte_exact(self):
        flow = self.flow("claude-code", self.codex, kind="sessions")
        flow.run()
        self.assertEqual({o["op"] for o in flow.ops}, {"archive"})
        rollout = next(o for o in flow.ops if o["origin"].endswith("abc.jsonl"))
        self.assert_same_bytes(next((self.sb.home / ".codex/sessions").rglob("*.jsonl")), rollout["dest"])
        self.assertEqual(bagtools.tree(flow.t.home), flow.before)


if __name__ == "__main__":
    unittest.main()
