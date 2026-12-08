"""Test helpers: read and rewrite bundles with consistent manifests, build hostile archives, drive a target harness."""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import unittest
import warnings
import zipfile
from pathlib import Path

import helpers

TAG_FILES = ("bagit.txt", "bag-info.txt", "bundle.json", "COVERAGE.md", "REDACTIONS.md")


def sha(data: bytes, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, data).hexdigest()


def fingerprint_from(tagmanifest_sha256: bytes) -> str:
    digest = sha(tagmanifest_sha256)[:20]
    return "-".join(digest[i:i + 4] for i in range(0, 20, 4))


def dump_ledger(ledger: dict) -> bytes:
    return (json.dumps(ledger, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")


class Bundle:
    """The members of one bag, keyed by their path below the top folder."""

    def __init__(self, top: str, members: dict):
        self.top, self.members = top, dict(members)

    @classmethod
    def read(cls, path):
        with zipfile.ZipFile(str(path)) as archive:
            top, members = None, {}
            for info in archive.infolist():
                if info.is_dir() or info.filename.startswith("__MACOSX/"):
                    continue
                head, _, rel = info.filename.partition("/")
                top = top or head
                members[rel] = archive.read(info)
        return cls(top, members)

    @property
    def ledger(self) -> dict:
        return json.loads(self.members["bundle.json"].decode("utf-8"))

    def set_ledger(self, ledger: dict) -> None:
        self.members["bundle.json"] = dump_ledger(ledger)

    def edit_ledger(self, edit) -> None:
        ledger = self.ledger
        edit(ledger)
        self.set_ledger(ledger)

    def objects(self) -> dict:
        return {rel: data for rel, data in self.members.items() if rel.startswith("data/objects/")}

    def item(self, **match) -> dict:
        found = [i for i in self.ledger["items"] if all(i.get(k) == v for k, v in match.items())]
        if len(found) != 1:
            raise AssertionError("expected one item matching %r, found %d" % (match, len(found)))
        return found[0]

    def payload(self, item_id: str) -> bytes:
        item = next(i for i in self.ledger["items"] if i["id"] == item_id)
        return self.members[item["payload"]]

    def set_payload(self, item_id: str, data: bytes) -> None:
        """Give one item new content: a new object, and the ledger fields that describe it."""
        ledger = self.ledger
        item = next(i for i in ledger["items"] if i["id"] == item_id)
        old = item["payload"]
        digest = sha(data)
        item.update(payload="data/objects/" + digest, sha256=digest, size=len(data))
        self.members["data/objects/" + digest] = data
        if not any(i.get("payload") == old for i in ledger["items"]):
            self.members.pop(old, None)
        self.set_ledger(ledger)

    def add_items(self, base_id: str, variants) -> list:
        """Append one copy of an item per variant (a dict of field overrides; None removes a field). Returns the new ids."""
        ledger = self.ledger
        base = next(i for i in ledger["items"] if i["id"] == base_id)
        ids = []
        for number, fields in enumerate(variants, 1):
            item = json.loads(json.dumps(base))
            item["id"] = "x%03d" % number
            for key, value in fields.items():
                if value is None:
                    item.pop(key, None)
                else:
                    item[key] = value
            ledger["items"].append(item)
            ids.append(item["id"])
        counts = {}
        for item in ledger["items"]:
            counts[item["disposition"]] = counts.get(item["disposition"], 0) + 1
        ledger["summary"] = {"items": len(ledger["items"]), "by_disposition": counts}
        self.set_ledger(ledger)
        return ids

    def reseal(self) -> str:
        """Recompute every manifest from the current members. Returns the new fingerprint."""
        names = sorted(self.objects())
        self.members["manifest-sha256.txt"] = "".join("%s  %s\n" % (sha(self.members[n]), n) for n in names).encode("ascii")
        self.members["manifest-sha512.txt"] = "".join("%s  %s\n" % (sha(self.members[n], "sha512"), n) for n in names).encode("ascii")
        tags = sorted(n for n in self.members if n in TAG_FILES or n.startswith("manifest-"))
        for algorithm in ("sha256", "sha512"):
            self.members["tagmanifest-%s.txt" % algorithm] = "".join(
                "%s  %s\n" % (sha(self.members[n], algorithm), n) for n in tags).encode("ascii")
        return fingerprint_from(self.members["tagmanifest-sha256.txt"])

    def write(self, path) -> Path:
        write_zip(path, [(self.top + "/" + rel, data) for rel, data in sorted(self.members.items())])
        return Path(path)


def write_zip(path, entries, compression=zipfile.ZIP_DEFLATED) -> Path:
    """Write a zip file from (name, data) pairs or (name, data, ZipInfo-field overrides); names are used as given."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(str(path), "w", compression) as archive:
            for entry in entries:
                name, data = entry[0], entry[1]
                info = zipfile.ZipInfo(name, (2025, 1, 1, 0, 0, 0))
                info.compress_type = compression
                for field, value in (entry[2] if len(entry) > 2 else {}).items():
                    setattr(info, field, value)
                archive.writestr(info, data)
    return Path(path)


def tamper(source, target, edit, reseal: bool = True):
    """Copy a bundle with edit(bundle) applied. Returns (path, fingerprint); the fingerprint is the new one when resealed."""
    bundle = Bundle.read(source)
    edit(bundle)
    fingerprint = bundle.reseal() if reseal else fingerprint_from(bundle.members["tagmanifest-sha256.txt"])
    return bundle.write(target), fingerprint


def zip_fingerprint(path) -> str:
    return fingerprint_from(Bundle.read(path).members["tagmanifest-sha256.txt"])


def tree(root) -> dict:
    """Relative posix path to SHA-256 for every file below root; empty when root does not exist."""
    root, found = Path(root), {}
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_file() or path.is_symlink():
                found[path.relative_to(root).as_posix()] = sha(path.read_bytes()) if path.is_file() else "link"
    return found


def listing(root) -> set:
    root = Path(root)
    return {p.relative_to(root).as_posix() for p in root.rglob("*")} if root.is_dir() else set()


def members_with(zip_path, needles) -> list:
    """Names of the members (or the member names) of a zip file that contain any of the byte strings."""
    hits = []
    with zipfile.ZipFile(str(zip_path)) as archive:
        for info in archive.infolist():
            data = archive.read(info)
            for needle in needles:
                if needle in data or needle in info.filename.encode("utf-8"):
                    hits.append((info.filename, needle[:6]))
    return hits


def secret_needles(value: str, minimum: int = 8) -> list:
    """The value, every prefix of at least minimum characters, and the SHA-256 and SHA-512 digests, as bytes."""
    raw = value.encode("utf-8")
    needles = [raw[:n] for n in range(minimum, len(raw) + 1)]
    for algorithm in ("sha256", "sha512"):
        digest = sha(raw, algorithm)
        needles += [digest.encode(), digest.upper().encode(), bytes.fromhex(digest)]
    return needles


def make_link(link, target) -> None:
    """Create a directory link (symbolic link, or a junction on Windows); skips the test when the platform refuses."""
    try:
        os.symlink(str(target), str(link), target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    if os.name == "nt":
        done = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        if done.returncode == 0:
            return
    raise unittest.SkipTest("this platform does not allow creating links or junctions")


def long_path(path) -> str:
    path = os.path.abspath(str(path))
    return "\\\\?\\" + path if os.name == "nt" and not path.startswith("\\\\?\\") else path


def put_long(path, data) -> None:
    os.makedirs(long_path(os.path.dirname(os.path.abspath(str(path)))), exist_ok=True)
    with open(long_path(path), "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def remove_long(path) -> None:
    shutil.rmtree(long_path(path), ignore_errors=True)


def flag_encrypted(path, name: str) -> None:
    """Set the encryption bit of one central directory record, the way a hostile archive would."""
    data = bytearray(Path(path).read_bytes())
    at = data.find(b"PK\x01\x02")
    while at >= 0:
        length = int.from_bytes(data[at + 28:at + 30], "little")
        if bytes(data[at + 46:at + 46 + length]) == name.encode("utf-8"):
            data[at + 8] |= 1
        at = data.find(b"PK\x01\x02", at + 4)
    Path(path).write_bytes(bytes(data))


def symlink_member(name: str, target: str):
    return (name, target.encode("utf-8"), {"external_attr": (stat.S_IFLNK | 0o777) << 16})


def codex_home(sandbox, with_secret: bool = False) -> Path:
    """A small Codex home plus a user-level skills folder. Content is synthetic."""
    base = sandbox.home / ".codex"
    put = helpers.put
    put(base / "AGENTS.md", "# Codex rules\n\nPrefer small diffs.\n")
    put(base / "config.toml", "\n".join([
        'model = "some-model"', 'approval_policy = "on-request"', "",
        "[mcp_servers.files]", 'command = "npx"', 'args = ["-y", "srv"]', 'env_vars = ["FILES_KEY"]', "",
        "[mcp_servers.web]", 'url = "https://example.com/mcp"', 'bearer_token_env_var = "WEB_TOKEN"', "",
        "[unknown_table]", "x = 1", ""]))
    put(base / "hooks.json", json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]}]}}))
    put(base / "agents/helper.toml",
        'name = "helper"\ndescription = "Helps with things."\ndeveloper_instructions = """\nYou are a helper.\n"""\n')
    put(base / "rules/default.rules", 'prefix_rule(pattern=["ls"], decision="allow")\n')
    put(base / "prompts/review.md", "Review the change.\n")
    put(base / "memories/notes.md", "- prefers tabs\n")
    put(base / "skills/.system/builtin/SKILL.md", "---\nname: builtin\ndescription: Bundled.\n---\n")
    put(base / "skills/plain/SKILL.md", "---\nname: plain\ndescription: A plain skill.\n---\n\nBody.\n")
    put(base / "skills/runner/SKILL.md", "---\nname: runner\ndescription: Runs things.\n---\n\nRun scripts/run.sh.\n")
    put(base / "skills/runner/scripts/run.sh", "#!/bin/sh\necho run\n")
    put(base / "sessions/2026/11/01/rollout-2026-11-01T10-00-00-abc.jsonl",
        json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [
            {"type": "input_text", "text": "Hello codex"}]}}) + "\n")
    put(base / "history.jsonl", json.dumps({"session_id": "abc", "ts": 1, "text": "Hello codex"}) + "\n")
    put(base / "auth.json", json.dumps({"OPENAI_API_KEY": helpers.fake_secret("tok")} if with_secret else {}))
    put(base / "log/codex.log", "log line\n")
    put(sandbox.home / ".agents/skills/agentskill/SKILL.md", "---\nname: agentskill\ndescription: Shared skill.\n---\n\nShared.\n")
    return base


def codex_project(sandbox, name: str = "cproj") -> Path:
    base = sandbox.work / name
    helpers.put(base / "AGENTS.md", "# Codex project rules\n")
    helpers.put(base / "sub/AGENTS.md", "# Codex sub rules\n")
    helpers.put(base / ".codex/config.toml", 'model = "project-model"\n')
    helpers.put(base / ".agents/skills/proj-skill/SKILL.md", "---\nname: proj-skill\ndescription: Project skill.\n---\n\nBody.\n")
    return base


def seal(sandbox, harness: str, name: str, args=(), decisions="include", elicited=None, sessions=False, review_extra=None, ok=True):
    """Inventory with the given arguments, decide every pending entry, and pack. Returns {kind: (zip path, fingerprint)}."""
    inventory, review = sandbox.work / (name + "-inv.json"), sandbox.work / (name + "-review.json")
    out = sandbox.work / ("out-" + name)
    sandbox.run("inventory", "--harness", harness, *args, "--out", inventory, "--review-template", review)
    chosen = json.loads(review.read_text(encoding="utf-8"))
    for key in chosen["entries"]:
        chosen["entries"][key] = {"decision": decisions, "reason": "test"}
    chosen["findings"].update(review_extra or {})
    review.write_text(json.dumps(chosen), encoding="utf-8")
    pack = ["pack", "--inventory", inventory, "--review", review, "--out", out, "--name", name]
    if elicited:
        pack += ["--elicited", elicited]
    if sessions:
        pack += ["--sessions", "all"]
    code, output = sandbox.run(*pack, ok=ok)
    if code:
        return {}
    return {kind: (out / ("%s-%s.zip" % (name, kind)), helpers.fingerprint_in(output, kind))
            for kind in ("core", "sessions") if (kind + " bundle:") in output}


class Target:
    """A target harness inside a sandbox: its roots, a project folder, a staging base and the plan, apply and rollback commands."""

    ROOTS = {"claude-code": (("user", ".claude"), ("global", ".claude.json")),
             "codex": (("user", ".codex"), ("agents", ".agents")), "generic": (("agents", ".agents"),)}

    def __init__(self, sandbox, harness: str, name: str):
        self.sb, self.harness, self.name = sandbox, harness, name
        self.base = sandbox.work / name
        self.home, self.staging, self.plans, self.project = self.base / "h", self.base / "stage", self.base / "plans", self.base / "proj"
        self.project.mkdir(parents=True, exist_ok=True)
        self.plans.mkdir(parents=True, exist_ok=True)
        self.count = 0

    def root(self, root_id: str) -> Path:
        return self.home / dict(self.ROOTS[self.harness])[root_id]

    def root_args(self) -> list:
        return [a for root_id, rel in self.ROOTS[self.harness] for a in ("--root", "%s=%s" % (root_id, self.home / rel))]

    def project_map(self, mapping: dict) -> Path:
        path = self.base / "pmap.json"
        path.write_text(json.dumps(mapping), encoding="utf-8")
        return path

    def plan(self, bundle, fingerprint, *extra, ok=True, mapping=None, staging=True, roots=True):
        """Run plan. Returns (plan path, output). The plan file only exists when the command succeeded."""
        self.count += 1
        out = self.plans / ("plan%d.json" % self.count)
        args = ["plan", "--bundle", bundle, "--fingerprint", fingerprint, "--target", self.harness, "--out", out]
        args += self.root_args() if roots else []
        args += ["--staging", self.staging] if staging else []
        args += ["--project-map", self.project_map(mapping)] if mapping else []
        _, output = self.sb.run(*args, *extra, ok=ok)
        return out, output

    def apply(self, plan, confirm=True, ok=True):
        return self.sb.run("apply", "--plan", plan, *(["--confirm"] if confirm else []), ok=ok)

    def ops(self, plan) -> list:
        return json.loads(Path(plan).read_text(encoding="utf-8"))["ops"]

    def receipt(self):
        found = sorted(self.staging.glob("*/receipt.json")) if self.staging.is_dir() else []
        return found[0] if found else None

    def stage_dir(self):
        found = [p for p in sorted(self.staging.iterdir()) if p.is_dir()] if self.staging.is_dir() else []
        return found[0] if found else None

    def run_receipt(self, command, *extra, ok=True):
        return self.sb.run(command, "--receipt", self.receipt(), *extra, ok=ok)

    def inside(self, path, folders=None) -> bool:
        """True when path is one of the folders this target may write to, or lies below one."""
        path = Path(os.path.realpath(str(path)))
        folders = folders or (self.home, self.staging, self.project)
        return any(base == path or base in path.parents for base in (Path(os.path.realpath(str(b))) for b in folders))

    def owns(self, path) -> bool:
        """True for the target's own roots and staging, its plan folder, and files directly in its base folder."""
        path = Path(os.path.realpath(str(path)))
        return self.inside(path, (self.home, self.staging, self.project, self.plans)) or path.parent == Path(os.path.realpath(str(self.base)))
