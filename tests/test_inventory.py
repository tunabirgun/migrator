"""Inventory and pack on the source side: classification, review decisions, secrets, invisible characters, locations."""
import io
import json
import re
import sys
import unicodedata
import unittest
from pathlib import Path

import bagtools
import helpers

TOMLLIB = helpers.load_module().tomllib


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def by_key(inventory):
    return {e["key"]: e for e in inventory["entries"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.sb = helpers.Sandbox()
        self.addCleanup(self.sb.close)
        self.n = 0

    def inventory(self, *args, harness="claude-code", ok=True):
        """Run inventory. Returns (output, inventory file, review file) with the two files as paths."""
        self.n += 1
        inv, rev = self.sb.work / ("inv%d.json" % self.n), self.sb.work / ("rev%d.json" % self.n)
        _, out = self.sb.run("inventory", "--harness", harness, *args, "--out", inv, "--review-template", rev, ok=ok)
        return out, inv, rev

    def decide(self, rev, decision="include", reason="test", only=None):
        chosen = load(rev)
        for key in chosen["entries"]:
            if only is None or key in only:
                chosen["entries"][key] = {"decision": decision, "reason": reason}
        Path(rev).write_text(json.dumps(chosen), encoding="utf-8")
        return chosen

    def pack(self, inv, rev, *extra, name="t", out=None, ok=True):
        out = out or self.sb.work / ("out-%s-%d" % (name, self.n))
        code, output = self.sb.run("pack", "--inventory", inv, "--review", rev, "--out", out, "--name", name, *extra, ok=ok)
        return output, Path(out)

    def ledger(self, out, name="t", kind="core"):
        return bagtools.Bundle.read(out / ("%s-%s.zip" % (name, kind))).ledger

    def payload(self, out, origin, name="t", kind="core"):
        bundle = bagtools.Bundle.read(out / ("%s-%s.zip" % (name, kind)))
        return bundle.payload(bundle.item(origin=origin)["id"])


class ReviewDecisions(Base):
    def test_unrecognized_file_and_undocumented_key_need_a_decision(self):
        self.sb.claude_home()
        out, inv, rev = self.inventory()
        pending = load(rev)["entries"]
        self.assertIn("user:odd", pending)
        self.assertIn("user:settings.json#/notADocumentedKey", pending)
        self.assertTrue(all(v["decision"] is None for v in pending.values()))
        self.assertIn("need a decision", out)
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn("no decision", output)
        self.assertFalse((self.sb.work / ("out-t-%d" % self.n) / "t-core.zip").exists())

    def test_one_decision_is_not_enough(self):
        self.sb.claude_home()
        _, inv, rev = self.inventory()
        self.decide(rev, only={"user:odd"})
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn("notADocumentedKey", output)
        self.assertNotIn("user:odd\n", output)
        self.decide(rev)
        self.pack(inv, rev)

    def test_exclusion_needs_a_reason_and_is_recorded_with_it(self):
        self.sb.claude_home()
        _, inv, rev = self.inventory()
        self.decide(rev, decision="exclude", reason="")
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn("no decision", output)
        self.decide(rev, decision="exclude", reason="scratch data, not wanted")
        _, out = self.pack(inv, rev)
        items = {i["origin"]: i for i in self.ledger(out)["items"]}
        for origin in ("odd", "settings.json"):
            self.assertIn(origin, items)
        odd = items["odd"]
        self.assertEqual((odd["disposition"], odd["reason"], odd["decided_by"]), ("excluded", "scratch data, not wanted", "user"))
        self.assertNotIn("payload", odd)
        coverage = bagtools.Bundle.read(out / "t-core.zip").members["COVERAGE.md"].decode("utf-8")
        self.assertIn("scratch data, not wanted", coverage)

    def test_included_unknown_file_is_stored_as_other(self):
        self.sb.claude_home()
        _, inv, rev = self.inventory()
        self.decide(rev)
        _, out = self.pack(inv, rev)
        items = self.ledger(out)["items"]
        thing = next(i for i in items if i["origin"] == "odd/thing.txt")
        self.assertEqual((thing["category"], thing["disposition"]), ("other", "verbatim"))
        self.assertEqual(self.payload(out, "odd/thing.txt"), b"unknown file\n")

    def test_every_item_has_one_recorded_disposition(self):
        packed = self.sb.pack()
        ledger = bagtools.Bundle.read(packed["core"][0]).ledger
        allowed = {"verbatim", "transformed", "semantic-change", "elicited", "non-transferable", "merged-into", "vendor-imported", "excluded"}
        self.assertTrue(all(i["disposition"] in allowed for i in ledger["items"]))
        self.assertEqual(ledger["summary"]["items"], len(ledger["items"]))
        self.assertEqual(sum(ledger["summary"]["by_disposition"].values()), len(ledger["items"]))
        self.assertEqual(len({i["id"] for i in ledger["items"]}), len(ledger["items"]))

    def test_state_that_changed_after_the_inventory_is_refused(self):
        self.sb.claude_home()
        _, inv, rev = self.inventory()
        self.decide(rev)
        helpers.put(self.sb.home / ".claude/newcomer/file.txt", "late\n")
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn("state changed", output)

    def test_output_inside_an_inventoried_root_is_refused(self):
        self.sb.claude_home()
        _, inv, rev = self.inventory()
        self.decide(rev)
        output, _ = self.pack(inv, rev, out=self.sb.home / ".claude" / "bundles", ok=False)
        self.assertIn("inside", output)

    def test_usage_errors(self):
        self.sb.run("inventory", "--harness", "nonesuch", "--out", self.sb.work / "x.json", ok=False)
        self.sb.run("inventory", "--harness", "claude-code", "--project", self.sb.work / "absent", "--out", self.sb.work / "y.json", ok=False)
        self.sb.run("pack", "--out", self.sb.work / "o", ok=False)


class Locations(Base):
    def test_relocated_home_is_used_and_reported(self):
        self.sb.claude_home()
        helpers.put(self.sb.home / ".claude/rules/home-only.md", "not the relocated home\n")
        alt = self.sb.work / "relocated"
        helpers.put(alt / "CLAUDE.md", "# Relocated\n")
        helpers.put(alt / "weird/planted.bin", b"\x00\x01\x02")
        helpers.put(alt / ".claude.json", json.dumps({"copyOnSelect": True}))
        self.sb.env["CLAUDE_CONFIG_DIR"] = str(alt)
        out, inv, rev = self.inventory()
        self.assertIn("CLAUDE_CONFIG_DIR", out)
        data = load(inv)
        roots = {r["id"]: r for r in data["roots"]}
        self.assertIn("CLAUDE_CONFIG_DIR", roots["user"]["resolved_by"])
        self.assertIn("CLAUDE_CONFIG_DIR", roots["global"]["resolved_by"])
        entries = by_key(data)
        self.assertIn("user:CLAUDE.md", entries)
        self.assertIn("global:.claude.json#/copyOnSelect", entries)
        self.assertFalse([k for k in entries if "home-only" in k])
        self.assertEqual(entries["user:weird"]["action"], "unrecognized")
        self.assertIn("user:weird", load(rev)["entries"])
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn("user:weird", output)
        self.decide(rev)
        self.pack(inv, rev)

    def test_relocated_codex_home_with_a_planted_file(self):
        alt = self.sb.work / "codex-elsewhere"
        helpers.put(alt / "AGENTS.md", "# Rules\n")
        helpers.put(alt / "skills/plain/SKILL.md", "---\nname: plain\ndescription: d.\n---\n")
        helpers.put(alt / "stray.dat", b"stray")
        self.sb.env["CODEX_HOME"] = str(alt)
        out, inv, rev = self.inventory(harness="codex")
        data = load(inv)
        self.assertIn("CODEX_HOME", {r["id"]: r for r in data["roots"]}["user"]["resolved_by"])
        self.assertEqual(by_key(data)["user:stray.dat"]["action"], "unrecognized")
        self.assertIn("user:stray.dat", load(rev)["entries"])
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn("no decision", output)

    def test_adapters_command_lists_every_harness_and_the_relocation(self):
        self.sb.env["CODEX_HOME"] = str(self.sb.work / "elsewhere")
        _, out = self.sb.run("adapters")
        for name in ("claude-code", "codex", "claude-science", "generic"):
            self.assertIn(name, out)
        self.assertIn("CODEX_HOME", out)

    def test_root_override_beats_the_environment(self):
        alt, other = self.sb.work / "from-env", self.sb.work / "from-flag"
        helpers.put(alt / "CLAUDE.md", "env\n")
        helpers.put(other / "CLAUDE.md", "flag\n")
        self.sb.env["CLAUDE_CONFIG_DIR"] = str(alt)
        _, inv, _ = self.inventory("--root", "user=%s" % other)
        roots = {r["id"]: r for r in load(inv)["roots"]}
        self.assertEqual(roots["user"]["resolved_by"], "command line")
        self.pack(inv, self.write_empty_review())
        self.assertEqual(Path(by_key(load(inv))["user:CLAUDE.md"]["path"]).read_bytes(), b"flag\n")

    def write_empty_review(self):
        path = self.sb.work / "empty-review.json"
        path.write_text(json.dumps({"entries": {}, "findings": {}}), encoding="utf-8")
        return path

    def test_no_user_reads_only_the_project(self):
        self.sb.claude_home()
        project = self.sb.project()
        _, inv, _ = self.inventory("--no-user", "--project", project)
        data = load(inv)
        self.assertEqual([r["id"] for r in data["roots"]], ["project:1"])
        self.assertTrue(data["entries"])
        self.assertTrue(all(e["root"] == "project:1" for e in data["entries"]))
        _, inv, _ = self.inventory("--no-user")
        self.assertEqual(load(inv)["entries"], [])

    def test_project_entries_carry_their_project(self):
        project = self.sb.project()
        _, inv, _ = self.inventory("--no-user", "--project", project)
        entries = by_key(load(inv))
        self.assertEqual(entries["project:1:CLAUDE.md"]["category"], "instructions")
        self.assertEqual(entries["project:1:sub/CLAUDE.md"]["role"], "nested")
        self.assertEqual(entries["project:1:.claude/skills/local-skill/SKILL.md"]["group"], ".claude/skills/local-skill")
        self.assertEqual({e["project"] for e in entries.values()}, {"project:1"})

    def test_extra_file_is_packed_as_other(self):
        extra = helpers.put(self.sb.work / "extras/notes.txt", "extra file\n")
        _, inv, rev = self.inventory("--no-user", "--extra", extra)
        entries = [e for e in load(inv)["entries"] if e["root"] == "extra"]
        self.assertEqual([(e["action"], e["category"]) for e in entries], [("pack", "other")])
        _, out = self.pack(inv, rev)
        item = next(i for i in self.ledger(out)["items"] if i["root"] == "extra")
        self.assertEqual(self.payload(out, item["origin"]), b"extra file\n")
        self.sb.run("inventory", "--harness", "claude-code", "--no-user", "--extra", self.sb.work / "absent.txt",
                    "--out", self.sb.work / "z.json", ok=False)

    def test_attach_with_a_label(self):
        folder = self.sb.work / "export-dir"
        helpers.put(folder / "session1.json", json.dumps({"title": "t"}))
        helpers.put(folder / "artifacts/figure.svg", "<svg/>")
        _, inv, rev = self.inventory("--no-user", "--attach", "exports=%s" % folder)
        entries = by_key(load(inv))
        self.assertEqual(sorted(entries), ["attached:1:exports/artifacts/figure.svg", "attached:1:exports/session1.json"])
        self.assertEqual({(e["category"], e["group"]) for e in entries.values()}, {("attachment", "exports")})
        _, out = self.pack(inv, rev)
        items = {i["rel"]: i for i in self.ledger(out)["items"]}
        self.assertEqual(sorted(items), ["artifacts/figure.svg", "session1.json"])
        self.assertEqual(self.payload(out, "exports/artifacts/figure.svg"), b"<svg/>")

    def test_attach_without_a_label_derives_one(self):
        folder = self.sb.work / "my export"
        helpers.put(folder / "a.json", "{}")
        single = helpers.put(self.sb.work / "single.json", "[]")
        _, inv, _ = self.inventory("--no-user", "--attach", folder, "--attach", single)
        entries = by_key(load(inv))
        self.assertIn("attached:1:my_export/a.json", entries)
        self.assertIn("attached:2:single.json/single.json", entries)
        self.sb.run("inventory", "--harness", "claude-code", "--no-user", "--attach", self.sb.work / "absent",
                    "--out", self.sb.work / "z.json", ok=False)

    def test_links_inside_the_home_are_not_followed(self):
        self.sb.claude_home()
        outside = self.sb.work / "outside"
        helpers.put(outside / "stolen.md", "outside content\n")
        base = self.sb.home / ".claude"
        bagtools.make_link(base / "rules/out-link", outside)
        bagtools.make_link(base / "skills/in-link", base / "docs")
        out, inv, rev = self.inventory()
        entries = by_key(load(inv))
        self.assertFalse([k for k in entries if "stolen.md" in k or k.startswith("user:rules/out-link/")])
        self.assertEqual(entries["user:rules/out-link"]["action"], "unrecognized")
        self.assertEqual(entries["user:rules/out-link"]["kind"], "link")
        self.assertIn("user:rules/out-link", load(rev)["entries"])
        inside = entries["user:skills/in-link"]
        self.assertEqual((inside["action"], inside["category"]), ("exclude", "link"))
        self.decide(rev)
        self.decide(rev, decision="exclude", reason="link, not wanted", only={"user:rules/out-link"})
        _, packed = self.pack(inv, rev)
        origins = [i["origin"] for i in self.ledger(packed)["items"] if i["disposition"] == "verbatim"]
        self.assertFalse([o for o in origins if "stolen" in o or "out-link" in o or "in-link" in o])

    def test_the_migrator_skill_inside_a_skill_folder_is_not_inventoried(self):
        self.sb.claude_home()
        base = self.sb.home / ".claude/skills/migrator"
        helpers.put(base / "SKILL.md", "---\nname: migrator\ndescription: This tool.\n---\n\nBody.\n")
        helpers.put(base / "scripts/migrator.py", "print('x')\n")
        helpers.put(base / "references/create.md", "Create.\n")
        _, inv, rev = self.inventory()
        entries = by_key(load(inv))
        own = [e for k, e in entries.items() if k.startswith("user:skills/migrator/")]
        self.assertEqual(len(own), 3)
        self.assertTrue(all(e["action"] == "exclude" and "migrator skill itself" in e["reason"] for e in own))
        self.assertFalse([k for k in load(rev)["entries"] if "skills/migrator" in k])
        self.decide(rev)
        _, out = self.pack(inv, rev)
        excluded = [i for i in self.ledger(out)["items"] if i["origin"].startswith("skills/migrator/")]
        self.assertEqual({i["disposition"] for i in excluded}, {"excluded"})

    def test_a_skill_that_only_shares_the_name_is_kept(self):
        base = self.sb.home / ".claude/skills/migrator"
        helpers.put(base / "SKILL.md", "---\nname: migrator\ndescription: Another skill.\n---\n")
        _, inv, _ = self.inventory()
        self.assertEqual(by_key(load(inv))["user:skills/migrator/SKILL.md"]["action"], "pack")

    def test_junk_files_follow_the_adapter_rules(self):
        base = self.sb.home / ".claude"
        helpers.put(base / "CLAUDE.md", "# Rules\n")
        helpers.put(base / ".DS_Store", b"\x00\x00")
        helpers.put(base / "rules/Thumbs.db", b"\x00")
        _, inv, rev = self.inventory()
        entries = by_key(load(inv))
        self.assertEqual(entries["user:.DS_Store"]["action"], "unrecognized")
        self.assertIn("user:.DS_Store", load(rev)["entries"])
        self.assertEqual(entries["user:rules/Thumbs.db"]["category"], "rules")
        output, _ = self.pack(inv, rev, ok=False)
        self.assertIn(".DS_Store", output)
        self.decide(rev, decision="exclude", reason="operating system litter")
        _, out = self.pack(inv, rev)
        ds = next(i for i in self.ledger(out)["items"] if i["origin"] == ".DS_Store")
        self.assertEqual((ds["disposition"], ds["reason"]), ("excluded", "operating system litter"))

    def test_codex_classification(self):
        bagtools.codex_home(self.sb, with_secret=True)
        _, inv, rev = self.inventory(harness="codex")
        entries = by_key(load(inv))

        def kind(key):
            return entries[key]["action"], entries[key]["category"]

        self.assertEqual(kind("user:auth.json"), ("non-transferable", "credentials"))
        self.assertEqual(kind("user:skills/.system"), ("exclude", "runtime"))
        self.assertEqual(kind("user:log"), ("exclude", "runtime"))
        self.assertEqual(kind("user:AGENTS.md"), ("pack", "instructions"))
        self.assertEqual(kind("user:agents/helper.toml"), ("pack", "agent"))
        self.assertEqual(kind("user:rules/default.rules"), ("pack", "exec-policy"))
        self.assertEqual(kind("user:prompts/review.md"), ("pack", "command"))
        self.assertEqual(kind("user:memories/notes.md"), ("pack", "memory"))
        self.assertEqual(kind("user:sessions"), ("session", "session"))
        self.assertEqual(kind("user:history.jsonl"), ("session", "prompt-history"))
        self.assertEqual(kind("agents:skills/agentskill/SKILL.md"), ("pack", "skill"))
        if TOMLLIB is not None:
            self.assertEqual(kind("user:config.toml#/mcp_servers/files"), ("pack", "mcp"))
            self.assertEqual(kind("user:config.toml#/unknown_table"), ("unrecognized", "unrecognized"))
            self.assertIn("user:config.toml#/unknown_table", load(rev)["entries"])
        else:
            self.assertEqual(kind("user:config.toml"), ("non-transferable", "settings"))
            self.assertTrue(load(inv)["warnings"])


class Secrets(Base):
    SECRETS = {name: name + "Xq9" + "Lw3Vt7" * 3 for name in ("sa", "sb", "sc", "sd", "se", "sf", "sg")}

    def plant(self):
        s = self.SECRETS
        base = self.sb.home / ".claude"
        helpers.put(base / "CLAUDE.md", "# Rules\n")
        helpers.put(base / "settings.json", json.dumps({"model": "m", "env": {"MY_VAR": s["sa"]}}))
        helpers.put(base / ".credentials.json", json.dumps({"claudeAiOauth": {"accessToken": s["sg"]}}))
        helpers.put(self.sb.home / ".claude.json", json.dumps({"mcpServers": {
            "files": {"command": "srv", "args": ["--api-key", s["sb"], "--password=" + s["sc"]], "env": {"PLAIN": s["sd"], "REF": "${REF}"}},
            "web": {"type": "http", "url": "https://user:" + s["se"] + "@example.com/mcp?x=1", "headers": {"X-Auth": s["sf"]}},
            "query": {"type": "http", "url": "https://example.com/mcp?key=" + s["sg"]}}}))
        return s

    def test_config_secrets_are_redacted_and_listed(self):
        self.plant()
        _, inv, rev = self.inventory()
        _, out = self.pack(inv, rev)
        rows = self.ledger(out)["redactions"]
        kinds = {r["kind"] for r in rows}
        self.assertTrue({"argument", "env-value", "url-credential", "header-value", "query-value"} <= kinds, kinds)
        self.assertTrue(all(r["action"] and r["pointer"].startswith("/") for r in rows))
        text = bagtools.Bundle.read(out / "t-core.zip").members["REDACTIONS.md"].decode("utf-8")
        for pointer in ("/mcpServers/files/args/1", "/env/MY_VAR", "/mcpServers/web/headers/X-Auth"):
            self.assertIn(pointer, text)
        redacted = {i["id"] for i in self.ledger(out)["items"] if "redacted" in i["flags"]}
        self.assertEqual(redacted, {r["item"] for r in rows})

    def test_url_credentials_without_a_query_are_redacted_and_pack_succeeds(self):
        password = "Pw" + "Zk4Rm8" * 3
        url = "https://user:%s@example.com/mcp" % password
        helpers.put(self.sb.home / ".claude.json", json.dumps({"mcpServers": {"web": {"type": "http", "url": url}}}))
        _, inv, rev = self.inventory()
        _, out = self.pack(inv, rev)
        self.assertEqual([r["kind"] for r in self.ledger(out)["redactions"]], ["url-credential"])
        self.assertEqual(bagtools.members_with(out / "t-core.zip", bagtools.secret_needles(password)), [])

    def test_url_with_several_query_values_is_redacted_and_pack_succeeds(self):
        value = "Qv" + "Zk4Rm8" * 3
        url = "https://example.com/mcp?key=%s&other=1" % value
        helpers.put(self.sb.home / ".claude.json", json.dumps({"mcpServers": {"web": {"type": "http", "url": url}}}))
        _, inv, rev = self.inventory()
        _, out = self.pack(inv, rev)
        self.assertTrue(self.ledger(out)["redactions"])
        self.assertEqual(bagtools.members_with(out / "t-core.zip", bagtools.secret_needles(value)), [])

    def test_no_secret_value_prefix_or_hash_reaches_either_zip(self):
        secrets = self.plant()
        helpers.put(self.sb.home / ".claude/projects/-tmp-proj/s1.jsonl",
                    json.dumps({"type": "user", "message": {"role": "user", "content": "hello"}}) + "\n")
        _, inv, rev = self.inventory()
        self.decide(rev)
        output, out = self.pack(inv, rev, "--sessions", "all")
        zips = sorted(out.glob("*.zip"))
        self.assertEqual(len(zips), 2)
        for value in secrets.values():
            self.assertNotIn(value, output)
            for path in zips:
                self.assertEqual(bagtools.members_with(path, bagtools.secret_needles(value)), [], (path.name, value[:4]))

    def test_the_inventory_file_holds_no_secret_value(self):
        secrets = self.plant()
        _, inv, rev = self.inventory()
        text = Path(inv).read_text(encoding="utf-8") + Path(rev).read_text(encoding="utf-8")
        for value in secrets.values():
            self.assertNotIn(value[:8], text)

    def test_secret_in_a_rule_file_blocks_sealing_without_echoing_it(self):
        secret = helpers.fake_secret()
        helpers.put(self.sb.home / ".claude/rules/leak.md", "Use this token: %s\n" % secret)
        helpers.put(self.sb.home / ".claude/CLAUDE.md", "# Rules\n")
        _, inv, rev = self.inventory()
        output, out = self.pack(inv, rev, ok=False)
        self.assertIn("blocked", output)
        self.assertIn("github-token", output)
        self.assertNotIn(secret, output)
        self.assertNotIn(secret[:8], output)
        self.assertFalse(list(out.glob("*.zip")) if out.exists() else [])
        self.assertFalse(list(out.glob(".*.partial")) if out.exists() else [])
        found = re.findall(r"\b([0-9a-f]{12}:github-token:\d+)\b", output)
        self.assertEqual(len(found), 1)

    def test_accepting_the_finding_id_lets_pack_proceed(self):
        secret = helpers.fake_secret()
        helpers.put(self.sb.home / ".claude/rules/leak.md", "Use this token: %s\n" % secret)
        _, inv, rev = self.inventory()
        output, _ = self.pack(inv, rev, ok=False)
        found = re.findall(r"\b([0-9a-f]{12}:[a-z0-9-]+:\d+)\b", output)
        self.assertIn("github-token", " ".join(found))
        review = load(rev)
        review["findings"] = {f: "   " for f in found}
        Path(rev).write_text(json.dumps(review), encoding="utf-8")
        self.pack(inv, rev, ok=False)
        review["findings"] = {f: "documentation example, not a live token" for f in found}
        Path(rev).write_text(json.dumps(review), encoding="utf-8")
        _, out = self.pack(inv, rev)
        accepted = self.ledger(out)["accepted_findings"]
        self.assertEqual(sorted(f["id"] for f in accepted), sorted(found))
        self.assertEqual({f["reason"] for f in accepted}, {"documentation example, not a live token"})
        self.assertEqual(self.payload(out, "rules/leak.md"), ("Use this token: %s\n" % secret).encode("utf-8"))

    def test_secret_in_a_transcript_blocks_the_sessions_bundle(self):
        secret = helpers.fake_secret()
        helpers.put(self.sb.home / ".claude/CLAUDE.md", "# Rules\n")
        helpers.put(self.sb.home / ".claude/projects/-tmp-proj/s1.jsonl", json.dumps(
            {"type": "user", "message": {"role": "user", "content": "my token is " + secret}}) + "\n")
        _, inv, rev = self.inventory()
        output, _ = self.pack(inv, rev, "--sessions", "all", ok=False)
        self.assertIn("github-token", output)
        self.assertNotIn(secret, output)
        _, out = self.pack(inv, rev, name="plain")
        self.assertEqual([p.name for p in out.glob("*.zip")], ["plain-core.zip"])
        self.assertEqual(bagtools.members_with(out / "plain-core.zip", [secret.encode()]), [])
        session = next(i for i in self.ledger(out, "plain")["items"] if i["category"] == "session")
        self.assertEqual(session["disposition"], "excluded")

    def test_secret_in_an_unstructured_file_is_found_by_its_shape(self):
        helpers.put(self.sb.home / ".claude/CLAUDE.md", "# Rules\n")
        pieces = {"private-key-block": "-----BEGIN RSA PRIVATE " + "KEY-----\nabc\n",
                  "aws-access-key-id": "id: AK" + "IA" + "ABCDEFGHIJKLMNOP\n",
                  "url-credential": "see https://user:" + "pa55w0rd@host.example/x\n",
                  "authorization-header": "Authorization: Bearer " + "abcdefghijklmnop1234\n"}
        for name, text in pieces.items():
            helpers.put(self.sb.home / (".claude/rules/%s.md" % name), text)
        _, inv, rev = self.inventory()
        output, _ = self.pack(inv, rev, ok=False)
        for name in pieces:
            self.assertIn(":%s:" % name, output)


class Invisible(Base):
    def test_block_level_character_in_a_rule_is_reported(self):
        helpers.put(self.sb.home / ".claude/rules/hidden.md", "Be kind" + chr(0x202E) + "evil\n")
        helpers.put(self.sb.home / ".claude/rules/tag.md", "x" + chr(0xE0041) + "y\n")
        helpers.put(self.sb.home / ".claude/rules/note.md", "a" + chr(0x200B) + "b\n")
        _, inv, rev = self.inventory()
        output, out = self.pack(inv, rev)
        items = {i["origin"]: i for i in self.ledger(out)["items"]}
        self.assertIn("invisible-block", items["rules/hidden.md"]["flags"])
        self.assertEqual(items["rules/hidden.md"]["invisible"]["block"], {"U+202E": 1})
        self.assertIn("invisible-block", items["rules/tag.md"]["flags"])
        self.assertIn("invisible-note", items["rules/note.md"]["flags"])
        self.assertNotIn("invisible-block", items["rules/note.md"]["flags"])
        _, verified = self.sb.run("verify", out / "t-core.zip", "--gate")
        self.assertIn("U+202E", verified)
        self.assertIn("2 item(s) with blocking invisible characters", verified)
        coverage = bagtools.Bundle.read(out / "t-core.zip").members["COVERAGE.md"].decode("utf-8")
        self.assertIn("U+202E", coverage)

    def test_invisible_characters_in_a_skill_and_a_memory_are_flagged(self):
        helpers.put(self.sb.home / ".claude/skills/odd/SKILL.md", "---\nname: odd\ndescription: d.\n---\n\nDo" + chr(0x2066) + "it\n")
        helpers.put(self.sb.home / ".claude/projects/-tmp-p/memory/MEMORY.md", "- remember" + chr(0x202A) + "this\n")
        _, inv, rev = self.inventory()
        _, out = self.pack(inv, rev)
        flagged = {i["category"] for i in self.ledger(out)["items"] if "invisible-block" in i["flags"]}
        self.assertEqual(flagged, {"skill", "memory"})


class Locations2(Base):
    def prepared(self):
        self.sb.claude_home()
        _, inv, rev = self.inventory()
        self.decide(rev)
        return inv, rev

    def test_unsafe_output_locations_are_refused(self):
        inv, rev = self.prepared()
        repo = self.sb.work / "repo"
        (repo / ".git").mkdir(parents=True)
        cases = [("git work tree", repo / "bundles")]
        cases += [("synchronised", self.sb.work / name / "bundles") for name in ("OneDrive - Test", "Dropbox", "Google Drive", "iCloudDrive")]
        for label, target in cases:
            with self.subTest(label=label, target=target.parent.name):
                output, out = self.pack(inv, rev, out=target, name="u" + str(len(target.parent.name)), ok=False)
                self.assertIn("refusing", output)
                self.assertFalse(out.exists() and list(out.glob("*.zip")))

    def test_unsafe_output_is_allowed_with_the_flag(self):
        inv, rev = self.prepared()
        target = self.sb.work / "Dropbox" / "bundles"
        _, out = self.pack(inv, rev, "--allow-unsafe-output", out=target)
        self.assertTrue((out / "t-core.zip").is_file())

    def test_output_below_the_onedrive_variable_is_refused(self):
        inv, rev = self.prepared()
        folder = self.sb.work / "cloud"
        folder.mkdir()
        self.sb.env["OneDrive"] = str(folder)
        output, _ = self.pack(inv, rev, out=folder / "x", ok=False)
        self.assertIn("OneDrive", output)

    def test_existing_bundle_is_never_overwritten(self):
        inv, rev = self.prepared()
        _, out = self.pack(inv, rev)
        before = (out / "t-core.zip").read_bytes()
        output, _ = self.pack(inv, rev, out=out, ok=False)
        self.assertIn("refusing to overwrite", output)
        self.assertEqual((out / "t-core.zip").read_bytes(), before)


class ByteExact(Base):
    def test_crlf_and_non_ascii_content_and_names_survive(self):
        name = "r" + chr(0xE8) + "gles-" + chr(0x65E5) + chr(0x672C) + ".md"
        text = "caf" + chr(0xE9) + " " + chr(0x65E5) + chr(0x672C) + "\r\nsecond line\r\n"
        files = {
            "CLAUDE.md": ("# Rules\r\n\r\nUse " + chr(0x201C) + "quotes" + chr(0x201D) + "\r\n").encode("utf-8"),
            "rules/" + name: text.encode("utf-8"),
            "rules/mixed.md": b"one\r\ntwo\nthree\rfour",
            "rules/bom.md": b"\xef\xbb\xbfbom start\r\n",
            "skills/crlf/SKILL.md": b"---\r\nname: crlf\r\ndescription: Windows line endings.\r\n---\r\n\r\nBody\r\n",
        }
        for rel, data in files.items():
            helpers.put(self.sb.home / ".claude" / rel, data)
        _, inv, rev = self.inventory()
        output, out = self.pack(inv, rev)
        self.assertTrue(output.isascii())
        bundle = bagtools.Bundle.read(out / "t-core.zip")
        found = {unicodedata.normalize("NFC", i["origin"]): bundle.payload(i["id"]) for i in bundle.ledger["items"] if i.get("payload")}
        for rel, data in files.items():
            self.assertEqual(found[unicodedata.normalize("NFC", rel)], data, rel)
        self.sb.run("verify", out / "t-core.zip", "--gate")

    def test_console_output_stays_ascii(self):
        module = helpers.load_module()
        buffer = io.BytesIO()
        stream = io.TextIOWrapper(buffer, encoding="cp1252", errors="strict")
        saved, sys.stdout = sys.stdout, stream
        try:
            module.say("caf" + chr(0xE9) + " " + chr(0x65E5) + chr(0x672C))
            stream.flush()
        finally:
            sys.stdout = saved
        self.assertTrue(buffer.getvalue().isascii())
        helpers.put(self.sb.home / (".claude/odd-" + chr(0x65E5) + "/f.txt"), "x")
        out, _, _ = self.inventory()
        self.assertTrue(out.isascii())
        self.assertIn("odd-", out)

    def test_long_paths_survive_pack_and_verify(self):
        base = self.sb.home / ".claude/skills/long"
        deep = base.joinpath(*["d" * 60] * 6)
        self.addCleanup(bagtools.remove_long, base)
        bagtools.put_long(base / "SKILL.md", "---\nname: long\ndescription: Deep.\n---\n")
        bagtools.put_long(deep / "file.md", "deep content\n")
        self.assertGreater(len(str(deep / "file.md")), 300)
        _, inv, rev = self.inventory()
        _, out = self.pack(inv, rev)
        ledger = self.ledger(out)
        deep_item = next(i for i in ledger["items"] if i["origin"].endswith("/file.md"))
        self.assertEqual(deep_item["rel"].count("/"), 6)
        self.assertEqual(self.payload(out, deep_item["origin"]), b"deep content\n")
        self.sb.run("verify", out / "t-core.zip", "--gate")

    def test_archive_junk_entries_do_not_break_verify(self):
        helpers.put(self.sb.home / ".claude/CLAUDE.md", "# Rules\n")
        _, inv, rev = self.inventory()
        _, out = self.pack(inv, rev)
        bundle = bagtools.Bundle.read(out / "t-core.zip")
        entries = [(bundle.top + "/" + rel, data) for rel, data in sorted(bundle.members.items())]
        entries += [("__MACOSX/" + bundle.top + "/._bagit.txt", b"\x00\x05"), (bundle.top + "/.DS_Store", b"x"),
                    (bundle.top + "/data/Thumbs.db", b"x"), (bundle.top + "/data/objects/._" + "a" * 64, b"x"),
                    (bundle.top + "/desktop.ini", b"[x]")]
        junk = bagtools.write_zip(self.sb.work / "junk.zip", entries)
        _, text = self.sb.run("verify", junk, "--fingerprint", bagtools.zip_fingerprint(out / "t-core.zip"), "--gate")
        self.assertIn("ignored", text)
        self.assertIn("valid bag", text)


if __name__ == "__main__":
    unittest.main()
