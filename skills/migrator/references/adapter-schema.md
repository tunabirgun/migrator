# Adapter schema

An adapter is one JSON file in `assets/adapters/` that tells `migrator.py` where a harness keeps its state, how to classify every file, and (for a target) where each category goes. Shipped adapters: `claude-code`, `codex`, `claude-science`, `generic`. This file lists every key the code reads. Keys the code does not read are marked.

## Loading

- Every `*.json` file directly inside the folder is read in name order. Sub-folders are ignored. A missing folder stops the command with `adapter directory not found: DIR (pass --adapters)`, a folder without `*.json` files with `no adapter files in DIR`, and a file that is not JSON with `cannot read JSON from PATH: ...`.
- Each file is validated on load. A failure stops every command with `adapter file NAME does not follow adapter schema 1: PROBLEM; PROBLEM` (at most the first ten problems). A file with the same `id` as an earlier file is refused (`its id ID is already used by another adapter file`); the earlier file is not replaced.
- Each rule's `match` is compiled when the file loads.
- `--adapters DIR` is accepted by every command and replaces the shipped folder entirely; copy the shipped files into DIR to keep them. `plan` records the option, and `apply`, `enable` and `promote` use the recorded folder.

What the validation checks, with the problem text it prints:

| Check | Problem text |
|---|---|
| `schema` is the integer 1 (not a boolean) | `its "schema" value is not the number 1` |
| `id` is text of at most 64 characters (letters, digits, dot, underscore, hyphen; the first a letter or digit) and `name` is text | `it needs an id and a name` |
| `rules`, `fields` and `places` are objects, every rule set is a list, `roots` is a list of objects, `project` is an object | `rules, fields, roots, places or project has the wrong type` (the checks below are skipped) |
| Every rule of a rule set has text `match`, an `action` that is one of `pack`, `exclude`, `non-transferable`, `session`, `itemise`, `review`, and a non-empty text `category` | `rule N of group G needs a match pattern, an action (one of ...) and a category` |
| An `itemise` rule names, in `fields`, a table that exists | `... names a field table that does not exist` |
| Every field table has `format` `json` or `toml` and an object `keys` | `field table T needs a format (json or toml) and keys` |
| Every rule in `keys`, in `default` and in `nested` has an `action` from the same list and a `category` (no `match`) | `key K of field table T needs an action (one of ...) and a category` |
| Every root has text `id`, text `default` and a `rules` that names an existing rule set | `root ID needs an id, a default path and an existing rule group` |
| `project`, when present, has a `rules` that names an existing rule set | `the project section names a rule group that does not exist` |
| Every `places` entry is an object; its `user` place, when present, is an object whose `root` is a root without `file: true` | `place C needs scopes, and its user scope needs a root that is a folder` |
| `sessions`, when present, is an object with a `root` that is a root without `file: true`, a text `dir` and a text `format` | `the sessions section needs a root that is a folder, a dir and a format` |

A file whose structure breaks the validation itself is reported as `it is malformed (ERRORTYPE)`. Nothing else is validated: `guards`, `managed`, `imports`, `convert`, `manual`, `notices`, the hook lists, `skill_frontmatter`, `formats` and the `project` place of `places` are used as written, and a mistake there surfaces when a command uses them.
- `adapters` lists each adapter as `ID  NAME  [STATUS; ROLES]`. The roles are `source` when the file has `rules` and `target` when it has `places`, joined by ` and ` (`no role` when neither). Each `root` line shows the path, how it was resolved and `present` or `absent`; `--root` is not accepted here.

## Top-level keys

| Key | Type | Meaning | Example (shipped) |
|---|---|---|---|
| `schema` | integer | Must be 1 | `1` |
| `id` | string | Name used with `--harness` and `--target`; recorded as `source.harness`. Letters, digits, dot, underscore and hyphen, at most 64 | `"codex"` |
| `name` | string | Display name | `"Claude Code"` |
| `status` | string | Shown by `adapters` and `inventory`; recorded as `source.adapter_status`. Not used for decisions | `"tested"` |
| `documentation` | list of strings | Sources the adapter was written from. Not read by the code | `["https://code.claude.com/docs/en/settings"]` |
| `checked` | string | Date of the last check against those sources. Not read by the code | `"2026-12-07"` |
| `roots` | list | State folders and files (below). Each names a rule set in `rules` | see Roots |
| `managed` | object | Platform to list of administrator-policy paths | `{"linux": ["/etc/claude-code"]}` |
| `imports` | object | `{"max_depth": N}`: follow `@path` imports in instruction and rules files, N levels deep. Absent: imports are not followed | `{"max_depth": 4}` |
| `project_key` | string | `replace-non-alnum`: the project key is the project path with every non-alphanumeric character replaced by a hyphen. Any other value: no key | `"replace-non-alnum"` |
| `needs_toml` | boolean | Warn when Python has no TOML reader (before 3.11) | `true` |
| `formats` | object | Format names: `agent`, `mcp`, `session`. Recorded in the ledger. A target converts agent files only between different values; an MCP server entry is rewritten in the target's dialect whenever both sides name one, also when they are equal, and the fields without a counterpart are listed in the notes (the original stays in `archive/originals/`) | `{"agent": "claude-md", "mcp": "claude-json", "session": "claude-code-jsonl"}` |
| `notes` | list of strings | Printed by `inventory` as `note: ...` | `"Quit Claude Science before packing, so that its database is complete on disk."` |
| `rules` | object | Rule sets: name to list of rules (below) | see Rules |
| `project` | object | How a `--project` folder is swept (below) | see Project |
| `fields` | object | Specs for composite configuration files (below) | see Fields |
| `places` | object | Target only: where each category is written. Validated: each value is an object and its `user` root is a folder root | see Places |
| `convert` | object | Target only: category on the source side to category on the target; used only when source and target differ | `{"command": "skill"}` |
| `skill_frontmatter` | list of strings | Frontmatter keys the target documents; others in the `SKILL.md` of a skill from another harness produce a note | `["name", "description", "license", "compatibility", "metadata", "allowed-tools"]` |
| `instruction_max_bytes` | integer | Size above which an instruction file gets a note | `32768` |
| `hook_events` | list of strings | Hook events the target accepts. Present: hooks are converted and staged, with a note for each event or handler type dropped | `["PreToolUse", "PermissionRequest", "PostToolUse", ...]` (shortened) |
| `hook_handlers` | list of strings | Handler types the target runs; default `["command"]` | `["command", "mcp_tool"]` |
| `sessions` | object | Target only: where native transcripts can be placed. Validated | see Sessions |
| `manual` | object | Category to advice text shown in the `How` column | `{"other": "Kept as a copy; move it where you need it"}` |
| `notices` | list of strings | Added to every plan as notes, and so printed by `plan` as `note: ...` | `"The generic target writes only AGENTS.md files and Agent Skills folders; everything else is kept in staging."` |
| `vendor_importer` | string | Added as a plan note when source and target differ (a different `id`) | `"Codex has its own /import for some other harnesses; compare its result with this plan before using both."` |
| `guards` | object | Files and folders hashed before and after `apply` and `enable` (below) | see Guards |

Status values in shipped adapters: `tested` (`claude-code`, `codex`), `specification-based` (`generic`), `documented, not tested on a live installation` (`claude-science`).

## Roots

```json
{"id": "user", "default": "~/.claude", "env": ["CLAUDE_CONFIG_DIR"], "scope": "user", "rules": "home"}
{"id": "global", "default": "~/.claude.json", "env": ["CLAUDE_CONFIG_DIR"], "env_join": ".claude.json",
 "scope": "user", "rules": "global", "file": true, "optional": true}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Root id; used in entry keys (`ID:origin`), by `--root ID=PATH`, by `places`, and by `guards` |
| `default` | string | Path when nothing overrides it; `~` and environment variables are expanded |
| `env` | list | Environment variables that relocate the root; the first one that is set wins |
| `env_join` | string | Appended to the variable's value (a file inside the relocated folder) |
| `xdg` | string | Supported, used by no shipped adapter: folder below `XDG_CONFIG_HOME` |
| `unless_env` | string | Supported, used by no shipped adapter: skip the root when that variable is set |
| `scope` | string | `user` by default; copied to entries |
| `rules` | string | Name of the rule set that classifies the root |
| `file` | boolean | The root is one file, classified by its base name |
| `optional` | boolean | No warning when the root is absent |

Order of resolution: `--root ID=PATH`, then `env`, then `xdg`, then `default`. `--root` is checked against the roots of the adapter that `inventory --harness` or `plan --target` names, file roots included: an unknown id stops the command with `--root names a root that the ID adapter does not have: NAMES (it has: ...)`, and a value that is not `ID=PATH` with `--root expects ID=PATH, got ...`. `inventory` prints the path, how it was resolved, and `MISSING` when absent. `plan` guards every root of the target, with these overrides (see Guards). Windows: when the default lies under `~` and a second copy exists under the `HOME` variable, a warning names it.

`managed` keys are `sys.platform` values (`win32`, `linux`, `darwin`). Each existing path becomes a `non-transferable` entry of category `managed-policy`.

## Rules

A rule set is an ordered list. Each rule is an object:

| Field | Meaning |
|---|---|
| `match` | Pattern for the entry path (required) |
| `action` | Required: `pack`, `itemise`, `session`, `exclude`, `non-transferable` or `review`; any other value fails validation. See `state-taxonomy.md` |
| `category` | Required: category name |
| `tree` | `true`: the rule applies to a directory and covers it as one entry; absent or false: it applies to files |
| `descend` | With `tree`: do not stop at the directory; classify its files individually. Lets a rule shield a folder from a later tree rule (`projects/*/memory` before `projects/*/*`) |
| `reason`, `user_action` | Text recorded on the item; `user_action` is the advice for `non-transferable` items |
| `scope` | Overrides the root's scope (`local` for `CLAUDE.local.md`) |
| `role` | Instruction role (`root`, `local`, `config-dir`, `nested`, `nested-local`, `override`, `nested-override`) |
| `fields` | Name of an entry in `fields`; needed by `itemise` |
| `group_depth` | The first N path segments form the item's `group` (a skill folder) |
| `key_depth` | The N-th path segment (1 based) is the item's `project_key` |
| `strip` | Remove the first N segments to get the item's `rel`; `0` keeps the whole path; absent: the item has no `rel` |

Example: `{"match": "skills/*/**", "action": "pack", "category": "skill", "group_depth": 2, "strip": 2}`.

Matching:

- The path is relative to the root, with `/` separators. Project folders add their name as a prefix (`.claude/rules/x.md`); `files` and nested files use their relative name.
- A symbolic link or junction is listed as a link entry before any rule is tried; a rule never covers one (see `security.md`).
- The first rule in list order that matches wins. Directories are tested only against rules with `tree: true`, files only against rules without it.
- A directory that matches no tree rule, or a rule with `descend`, is entered. A file that matches no rule is `unrecognized`.
- Matching is case-insensitive and anchored to the whole path.
- Pattern syntax, and nothing else: `**/` matches zero or more whole folders, `**` matches anything including `/`, `*` matches any characters except `/`, `?` matches one character except `/`. All other characters are literal. There are no character classes or braces.
- `skills/*/**` needs a folder and a slash after the skill name, so a file directly inside `skills/` is unrecognized.

## Fields

```json
"mcp-json": {"format": "json", "keys": {"mcpServers": {"action": "pack", "category": "mcp", "each": true, "scope": "project"}}}
```

- `format`: `json` or `toml`, used when the inventory reads the file. `pack` picks TOML for a path ending in `.toml` and JSON otherwise, whatever `format` says.
- `keys`: top-level key to rule. A rule has `action`, `category`, optional `reason`, `user_action`, `scope`, and:
  - `each`: one item per member of the object value (pointer `/key/member`, item name is the member).
  - `nested`: for a map of projects, an object `{sub: rule}`; each project's `sub` members become items with the project's key, and the project entry itself becomes one item (`trust` in the shipped adapters).
- `default`: rule for keys not listed. Absent: they are `unrecognized` and need a user decision (`configuration key that this adapter does not describe`).
- A file that does not parse becomes one `non-transferable` entry, and the inventory prints a warning.

## Project

```json
{"rules": "project", "dirs": [".claude"], "files": ["CLAUDE.md", "CLAUDE.local.md", ".mcp.json"],
 "nested": ["CLAUDE.md", "CLAUDE.local.md"], "nested_depth": 6}
```

- `rules`: rule set used for everything in the project.
- `dirs`: folders swept completely; a link there, or inside, is listed as a link entry.
- `files`: files at the project root; a link there is listed as a link entry.
- `nested`: file names searched in sub-folders (not the root), case-insensitive, to `nested_depth` levels (default 6); a link to a file with such a name is listed as a link entry, and a link to a folder is not entered; the search warns about linked folders it did not enter (`the search for nested instruction files in PROJECT did not enter N linked folder(s); ...`). Hidden folders, `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `target` and `.tox` are skipped, and the search stops after 20000 folders with a warning.
- No `project` key: a `--project` folder is not read and a warning says so.

## Places

```json
"skill": {"user": {"root": "agents", "dir": "skills"}, "project": {"dir": ".agents/skills"}}
```

`places` maps a category to a `user` and a `project` place. A missing level means no place there, and the item is held with the reason `the target has no place for CATEGORY at LEVEL level`. The `user` place needs a `root` that is a folder; the `project` place is checked when it is used. A project-scoped item (one with a project, or scope `project` or `local`) uses the `project` place and needs a mapped folder.

| Field | Meaning |
|---|---|
| `root` | User level: root id the folder lives in. Project places are relative to the mapped project folder |
| `dir` | Folder below the root or project; the item's `rel` follows |
| `file` | One file name instead of a folder (`keybindings.json`) |
| `names` | Instructions only: role to file name (`{"root": "AGENTS.md", "override": "AGENTS.override.md"}`) |
| `format`, `extension` | Agents: the format name to produce and its file extension (`codex-toml`, `.toml`) |

## Sessions

```json
{"root": "user", "dir": "projects", "format": "claude-code-jsonl", "key_max": 200,
 "resume": "claude --resume <session-id> (or the absolute path of the .jsonl file)"}
```

Only with `plan --place-sessions`, when the source `formats.session` equals `format`, the project is mapped, the key derived from the mapped path (every non-alphanumeric character replaced by a hyphen) is not longer than `key_max` (default 200), and the item has no blocking invisible characters and is not runnable. `root` must be a folder root and `dir` and `format` must be text. `resume` text is printed in `MANUAL.md` under archived copies.

## Guards

Keyed by root id, plus `project` for mapped project folders. Each entry is an object:

| Field | Meaning |
|---|---|
| `path` | File or folder below the root or project |
| `dir` | `true`: hash every runnable file in the folder (non-inert file types, and Markdown with executable frontmatter or inline shell) |
| `pointers` | JSON file: hash only these JSON pointers (`*` matches any member), for example `/projects/*/mcpServers` |
| neither | Hash the whole file |

Guards are evaluated for every adapter in the folder, not only the target, so a run that touches any harness's guarded paths is caught. The target's roots, file roots included, are taken with the `--root` overrides; the roots of the other adapters at their default or environment-variable locations. A `project` entry applies to every folder in the project map. Guards are not validated.

## Add an adapter and test it

1. Create a folder DIR. Copy `generic.json` into it as `ID.json`; copy the shipped files too if you want them listed.
2. Edit `id`, `name`, `status`, `roots` (the real default folder; each root needs a `rules` value naming a rule set), `rules` (one rule per kind of file, each with `match`, `action` and `category`, most specific first, tree rules for rebuildable folders with `action` `exclude`), and, for a target, `places`, `formats`, `manual`, `guards`.
3. Make an isolated home: an empty temporary folder, with `HOME` and `USERPROFILE` set to it and `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_CONFIG_HOME` and the OneDrive variables unset. Put sample files in the folder your `default` names.
4. List adapters. Expect `ID  NAME  [STATUS; source ...]` and one `root` line per root, `present` or `absent`. A mistake in the file stops the listing with `adapter file NAME does not follow adapter schema 1: ...`; correct what it names and run the command again.

```text
python -I scripts/migrator.py adapters --adapters DIR
```

5. Inventory the sample. Expect the harness line, one count line per `action / category`, and a list of entries that need a decision.

```text
python -I scripts/migrator.py inventory --adapters DIR --harness ID --out INVENTORY --review-template REVIEW
```

6. Read the counts and the list. Every file must land in the category you intended; anything listed as needing a decision lacks a rule. Edit the rules and repeat from step 5 with a new `--out`, because outputs are never overwritten.
7. For a target, pack a sample (`bundle-format.md`) and run `plan --target ID` with `--staging` in the isolated folder; check every operation and destination in the plan before using the adapter on real state.

End of file: migrator 1.0.0, references/adapter-schema.md, 205 lines.
