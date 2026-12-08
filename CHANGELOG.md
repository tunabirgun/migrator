# Changelog

## 1.1.0 (2026-12-08)

- New command `sessions`: writes conversations from another application (Claude Science exports and data folder, JSON, JSON Lines, SQLite) as session files that Claude Code resumes. Text, order and times are kept; tool calls and results become uncut text records; reasoning blocks and attachments stored outside the messages stay in the archived source and are counted. Lists only, unless `--confirm` is given; never overwrites; recorded in the receipt and removed by `rollback`.
- A repeated conversion of the same source for the same project names the same session and writes nothing twice.
- Documents: sessions from Claude Science to Claude Code, the route for two applications on one computer, and the onward move to the Claude Code of another account.
- Resuming a converted session and a session placed for a second project folder was checked in Claude Code 2.1.330 with a synthetic conversation.

## 1.0.0 (2026-12-08)

First version.

- Script commands: `adapters`, `inventory`, `pack`, `verify`, `plan`, `apply`, `enable`, `promote`, `rollback`, `transcript`, `chat`. One Python file, standard library only, no network access.
- Bundle format: a BagIt 1.0 bag in a zip file, with a ledger that records one disposition per item, a core bundle and an optional sessions bundle, and a fingerprint of the tag manifest. Bundle names have at most 80 characters, which limits `--name` to 71.
- Adapters: Claude Code and Codex as source and target, a generic adapter for AGENTS.md and Agent Skills folders, and Claude Science as a source. Adapters are validated on load; a `--root` id that the adapter does not have is refused.
- The Claude Science adapter follows the vendor's documentation and has not been tested on a live installation. The other adapters are tested on synthetic fixtures only.
- Inventory: every entry is classified; entries that no rule describes need the user's decision in a review file, and any entry can be excluded with a reason. Symbolic links and junctions are never followed silently; `--follow-links` reads them with cycle protection.
- Gates on both sides: secret detection (UTF-16 text with a byte-order mark included), invisible characters, unscannable archives, executable classification, suspicious-text flags and configuration redaction, including credentials and query values in URLs. Files over 4 MiB are not content-inspected beyond the secret, archive and invisible-character scans. `pack` verifies each sealed zip and leaves none behind on failure.
- Elicited state: memories, decisions, handoff digests, probes and copied instructions written by a model, reviewed by the user and marked as elicited; `promote` turns approved records into one reference skill.
- Target-side safety: a plan before any write, new files only, a staging folder for everything that needs a decision, a before-and-after check of settings and runnable files, a receipt, and rollback.
- Control characters and lone surrogates in ledger text are refused by `verify` and `pack`.
- Configuration redaction covers command-line arguments: environment assignments, header arguments and addresses; an address that cannot be parsed is redacted whole.
- A fault of the script prints one `migrator: internal error` line and ends with status 3; refusals keep status 1.
- On POSIX, every file and folder the script creates is owner-only (umask 077).
- Conversions for the target: Claude Code and Codex agents, commands to skills, MCP servers and hooks as snippets; each original is kept in the staging folder.
- Sessions: `--place-sessions` puts Claude Code transcripts where Claude Code resumes them; other sessions are archived. `transcript` renders JSON, JSON Lines and SQLite conversation files as Markdown.
- Chat products: `chat` exports a bundle as Markdown parts of a chosen size for pasting, and `references/chat.md` describes the manual procedure for both directions.
