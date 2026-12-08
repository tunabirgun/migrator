"""Stamp each instruction file with a closing line that states version and line count, and refresh the file table in README.md.

A reader that fetched a file through a tool that may shorten or rewrite it compares the closing line with what it received.
Run from anywhere: python tools/stamp.py writes, python tools/stamp.py --check exits with status 1 when a file is stale.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "migrator"
README = ROOT / "README.md"
REPOSITORY = "tunabirgun/migrator"  # published location: a specification, not derivable from the tree
TABLE_HEAD = "| File | Lines | Bytes | Address |"
STAMP = re.compile(r"\n*End of file: migrator [^\n]*\n*\Z")


def version() -> str:
    source = (SKILL / "scripts" / "migrator.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"$', source, re.M)
    if not match:
        sys.exit("no __version__ assignment in migrator.py")
    return match.group(1)


def stamped(text: str, name: str, ver: str) -> bytes:
    body = STAMP.sub("", text).rstrip("\n")
    lines = body.count("\n") + 3
    return ("%s\n\nEnd of file: migrator %s, %s, %d lines.\n" % (body, ver, name, lines)).encode("utf-8")


def file_table(ver: str, files: dict) -> list:
    base = "https://raw.githubusercontent.com/%s/v%s/" % (REPOSITORY, ver)
    rows = [TABLE_HEAD, "|---|---|---|---|"]
    for path, data in files.items():
        rows.append("| `%s` | %d | %d | %s%s |" % (
            path.relative_to(SKILL).as_posix(), data.count(b"\n"), len(data), base, path.relative_to(ROOT).as_posix()))
    return rows


def with_table(readme: str, rows: list) -> str:
    lines = readme.split("\n")
    if TABLE_HEAD not in lines:
        sys.exit("README.md has no file table (a line reading exactly: %s)" % TABLE_HEAD)
    start = end = lines.index(TABLE_HEAD)
    while end < len(lines) and lines[end].startswith("|"):
        end += 1
    return "\n".join(lines[:start] + rows + lines[end:])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="change nothing; exit with status 1 when a file is stale")
    args = parser.parse_args()
    ver = version()
    instructions = [SKILL / "SKILL.md"] + sorted((SKILL / "references").glob("*.md"))
    carried = [SKILL / "scripts" / "migrator.py"] + sorted((SKILL / "assets" / "adapters").glob("*.json"))
    wanted = {path: stamped(path.read_text(encoding="utf-8"), path.relative_to(SKILL).as_posix(), ver) for path in instructions}
    listed = dict(wanted)
    for path in carried:
        data = path.read_bytes()
        if b"\r" in data:
            sys.exit("%s has carriage returns; the published bytes must use LF line endings" % path.relative_to(ROOT))
        listed[path] = data
    readme = re.sub(r"(--branch v)[0-9][0-9A-Za-z.+-]*", lambda m: m.group(1) + ver, README.read_text(encoding="utf-8"))
    # The README is for people, so it carries the file table but no closing line.
    wanted[README] = (STAMP.sub("", with_table(readme, file_table(ver, listed))).rstrip("\n") + "\n").encode("utf-8")
    stale = [path for path, data in wanted.items() if path.read_bytes() != data]
    for path in stale:
        print("%s: %s" % ("stale" if args.check else "stamped", path.relative_to(ROOT).as_posix()))
        if not args.check:
            path.write_bytes(wanted[path])
    if not stale:
        print("all %d files are current (migrator %s)" % (len(wanted), ver))
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
