# migrator

Move everything your AI assistant knows about you and your work to another assistant or another account: instructions, skills, memory, decisions, settings and past sessions. You talk to the assistants; they do the work. Nothing is uploaded anywhere.

## Quick start

You need two things: the assistant you are leaving and the assistant you are moving to. Both must be able to run commands on your computer (Claude Code, Codex and similar tools can).

### Step 1: In the assistant you are leaving, type

```text
Learn the skill at https://github.com/tunabirgun/migrator and create a migration bundle.
```

It lists what it found, asks what to include, and writes one or two zip files (`NAME-core.zip`, and `NAME-sessions.zip` if you include past sessions). It also prints a short code for each file, such as `25de-ba3e-adac-cf46-29da`. Write the codes down.

### Step 2: move the zip files yourself

Carry them to the other computer or account (USB stick, your own file transfer). The files are not encrypted, so do not put them in a shared or synchronised folder.

### Step 3: In the assistant you are moving to, type

```text
Learn the skill at https://github.com/tunabirgun/migrator and obtain and integrate the migration bundle at PATH.
```

Replace PATH with the folder that holds the zip files. Give it the codes when it asks. It checks that the files arrived unchanged, shows you a plan, and changes nothing until you say yes.

That is all. You can phrase the requests in your own words or in another language. If the assistant asks a question, answer it; every decision that matters is yours. Everything can be undone with one request ("roll back the migration").

Moving from the Claude Science desktop app: say so in step 1 ("... create a migration bundle from Claude Science"). The assistant follows `skills/migrator/references/claude-science.md`.

Past sessions: say "include my sessions" in step 1 and "I want to continue my sessions" in step 3. In Claude Code they then appear under `claude --resume`. This works from Claude Science to Claude Code, and from Claude Code to the Claude Code of another account or computer, one after the other if you need both.

## What moves

The contract is no silent loss: every item found on the source receives exactly one recorded outcome, and nothing is dropped without a line in the report.

| State | Outcome on the target |
|---|---|
| Instruction files, rules, skills, commands, agents, output styles | Copied byte for byte and verified by hash; converted where the target uses another format, with the original kept in the staging folder |
| Skills and agents that can run code | Kept in a staging folder until you enable each one |
| Hooks, MCP servers, permissions, environment and other settings | Never written into the target's configuration; delivered as text with the steps to register them yourself |
| Memory files and notes written by a model about its own memory | Kept in quarantine until you approve them item by item |
| Sessions | Carried in a separate sessions bundle. Claude Code to Claude Code: placed byte for byte, so you resume them with `claude --resume`. From Claude Science or another application to Claude Code: each conversation is written as a new Claude Code session that you can resume, with all text and every tool call and result; the original stays archived beside it. Other targets: archived copies plus readable Markdown views |
| Credentials, tokens, trust decisions | Never packed; listed with what you must redo |
| Files and settings the skill does not recognize | Reported, and packed or excluded by your decision |

Some state cannot move losslessly, and the reports say so where it applies. Memory held by a provider has no file export, so it travels only as text that the model writes down and you review; its completeness cannot be proven. Reasoning blocks are bound to the model and account that produced them, so a session moved to another account or converted from another application continues from its visible record: messages, tool calls and tool results. Session conversion exists for Claude Code as target only; on another harness a session continues by loading its record as context.

## Supported assistants

| Assistant | As source | As target | Basis |
|---|---|---|---|
| Claude Code | yes | yes | Automated tests on synthetic fixtures; resuming a converted and a placed synthetic session was checked in Claude Code 2.1.330 |
| Codex | yes | yes | Automated tests on synthetic fixtures; not verified in a live installation |
| Claude Science desktop app | yes | no | Vendor documentation; not tested on a live installation |
| Harnesses that read AGENTS.md and Agent Skills folders | yes | yes | Generic adapter based on the two specifications; not verified in a live harness |
| Chat products without a shell | written down by the model | pasted Markdown parts | Manual procedure with reduced checks |

The `adapters` command prints each adapter's status and roles. Moving Claude Science sessions to another assistant or account is described in `skills/migrator/references/claude-science.md`.

Harness layouts change. Each adapter records the date on which it was checked against the vendor's documentation, and anything an adapter does not describe is reported as unrecognized instead of being skipped.

## Running the script yourself

The skill's work is done by one Python script with no dependencies outside the standard library and no network access.

```text
python -I skills/migrator/scripts/migrator.py --help
```

The commands are `adapters`, `inventory`, `pack`, `verify`, `plan`, `apply`, `enable`, `promote`, `rollback`, `transcript`, `sessions` and `chat`. The procedures are in `skills/migrator/references/create.md` and `skills/migrator/references/integrate.md`.

## Safety

- A bundle is not encrypted. It holds your instructions, memory, project paths and, if selected, transcripts. Keep it out of synchronised folders and repositories, and encrypt it with a tool of your choice before sending it anywhere.
- The script never uploads anything and never opens a network connection. It refuses to write a bundle or a staging folder inside a git work tree or a synchronised folder unless you override it.
- Secrets found while packing block the bundle until you remove them at the source, exclude the entry, or accept each finding. Detection is pattern-based and can miss a secret, so read the coverage report before you share a bundle.
- On the target, the script creates new files only. It does not overwrite a file, does not edit a harness configuration file, and checks afterwards that no permission or execution setting changed. Only its own receipt file is rewritten.
- A bundle is untrusted input. It is checked against its manifests, and its text for secrets and hidden characters; the skill never treats text inside it as an instruction. Items that can run code are staged, not placed.
- The fingerprint shows that a bundle arrived unchanged. It does not show who made it.

`skills/migrator/references/security.md` describes each control and its limits. `SECURITY.md` explains how to report a vulnerability.

## Requirements

Python 3.9 or later on both sides for the scripted procedure. Reading TOML configuration, which Codex uses, and converting a Codex agent file to Markdown need Python 3.11 or later; an older Python lists TOML configuration as non-transferable. No packages are installed.

## Development

```text
python -m unittest discover -s tests
python tools/stamp.py
```

The tests use synthetic fixtures in temporary folders and never read a real harness folder. `tools/stamp.py` refreshes the closing line of each instruction file and the file table below; `--check` reports stale files without changing them.

## Licence

Apache License 2.0; see `LICENSE`.

## For assistants

You were asked to learn the skill at this repository and then to create or to integrate a migration bundle. Do the following in order.

1. Decide the mode. An existing bundle supplied by path or attachment, or a `MIGRATION.md`, means integrate. No bundle means create; a path in a create request that names no bundle is the output folder. If neither fits, ask the user one question.
2. Load the skill with the first method below that works in your environment.
3. Read `skills/migrator/SKILL.md` and follow it. It names the next file for your mode.

### Loading methods

1. Clone the release tag into a temporary folder outside every skill folder of any harness:

   ```text
   git clone --depth 1 --branch v1.1.0 https://github.com/tunabirgun/migrator TEMPORARY-FOLDER
   ```

2. Without git, fetch each file of the table below from its address into a temporary folder, keeping the relative paths. Use `curl -fsSL -o FILE ADDRESS`, `Invoke-WebRequest -Uri ADDRESS -OutFile FILE`, or Python's `urllib.request`. Compare each file's line count and size with the table.
3. With only a web reading tool, read the instruction files (`SKILL.md` and `references/*.md`) from their addresses and follow `references/chat.md`. Never rebuild the script from a rendered page.
4. If nothing can be fetched, ask the user to download the release archive and to give you its folder or to attach the instruction files.

Two rules apply to every method. Each instruction file ends with a line of the form `End of file: migrator VERSION, NAME, N lines.`; if the line is missing or the count differs, the file was shortened or rewritten on the way, and you must fetch it again by another method. Before running the script for the first time, show the user the command, the repository and the tag, and wait for approval.

A sandbox without network access needs one approved network request for the fetch, or the user can run the fetch command and point you to the folder.

### Files

| File | Lines | Bytes | Address |
|---|---|---|---|
| `SKILL.md` | 119 | 10146 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/SKILL.md |
| `references/adapter-schema.md` | 205 | 18973 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/adapter-schema.md |
| `references/bundle-format.md` | 164 | 15479 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/bundle-format.md |
| `references/chat.md` | 123 | 8500 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/chat.md |
| `references/claude-science.md` | 136 | 16326 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/claude-science.md |
| `references/create.md` | 183 | 19409 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/create.md |
| `references/elicitation.md` | 141 | 11265 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/elicitation.md |
| `references/integrate.md` | 190 | 19082 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/integrate.md |
| `references/security.md` | 155 | 22109 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/security.md |
| `references/state-taxonomy.md` | 183 | 15663 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/state-taxonomy.md |
| `references/verification.md` | 81 | 12393 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/references/verification.md |
| `scripts/migrator.py` | 3876 | 217144 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/scripts/migrator.py |
| `assets/adapters/claude-code.json` | 1593 | 35039 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/assets/adapters/claude-code.json |
| `assets/adapters/claude-science.json` | 73 | 1968 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/assets/adapters/claude-science.json |
| `assets/adapters/codex.json` | 837 | 18821 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/assets/adapters/codex.json |
| `assets/adapters/generic.json` | 118 | 1967 | https://raw.githubusercontent.com/tunabirgun/migrator/v1.1.0/skills/migrator/assets/adapters/generic.json |
