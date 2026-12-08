# State taxonomy

Every item found on the source receives one category, one scope and, at pack time, exactly one disposition. On the target, `plan` gives every item that has a payload in the bundle at most one operation. Field names are those of `bundle.json` (`bundle-format.md`).

## Inventory actions

The adapter rule (or the user's review decision) assigns an action to each entry before packing.

| Action | Meaning | Disposition after pack |
|---|---|---|
| `pack` | Store the file, or every file of a tree rule | `verbatim` (field entries: `transformed`) |
| `itemise` | A composite configuration file: store each key as its own item, not the file | parent `transformed` without payload, plus one item per key |
| `session` | Transcript or history file; stored only when selected | `verbatim`, or `excluded` when not selected |
| `exclude` | Rebuildable state, or a link whose target this inventory already reads (category `link`) | `excluded` |
| `non-transferable` | Cannot move; the user acts on the target | `non-transferable` |
| `review` | Supported by the code, used by no shipped adapter: forces a user decision | decided like `unrecognized` |
| `unrecognized` | No rule describes the entry, or a link that is not read in place, or a folder that cannot be listed, or a device, pipe or socket (kind `unreadable`, reason `not a regular file (a device, a pipe or a socket), so it cannot be packed`), or a key the adapter does not know | `pack` as category `other`, or `excluded`; only after a decision. A link, an unreadable folder or a device, pipe or socket can only be excluded |

`pack` stops until every `unrecognized` or `review` entry has `include`, or `exclude` with a reason, in the review file. A directory holding only unrecognized files is reported as one tree entry.

- Any entry can be excluded in the review file with a reason, whatever its action: the item becomes `excluded`, `decided_by` `user`. `include` changes nothing for an entry that has a rule.
- A decision on a composite file covers its field entries; a decision key that is not in the inventory stops `pack`.
- `inventory --follow-links` replaces a link by what it points to, classified as part of the folder that held the link. A link inside a tree entry or an attached folder is only counted and warned about.

## Categories

The last column marks categories that count as able to run code or redirect traffic (`executable` flag, staged on the target).

| Category | Meaning | Runs code |
|---|---|---|
| `instructions` | Standing instruction files: `CLAUDE.md`, `AGENTS.md`, local, override and nested variants, files pulled in by `@path` imports | |
| `rules` | Rule files in a rules folder | |
| `skill` | Skill folders; each file is one item, tied together by `group` | by content |
| `command` | Slash commands (Claude Code) and custom prompts (Codex) | by content |
| `agent` | Sub-agent definitions (`.md` or `.toml`) | by content |
| `output-style`, `theme`, `keybindings`, `plan` | Folders or files of that name in a Claude Code home | |
| `workflow` | Workflow definitions | yes |
| `exec-policy` | Command approval rule files (Codex `rules/`) | yes |
| `memory` | Memory files of the source (project memory, Codex memories) | |
| `agent-memory` | Memory files kept per agent | |
| `session` | Conversation transcripts, including sub-agent transcripts and session indexes and databases | |
| `prompt-history` | Prompt history file | |
| `attachment` | Files or folders added with `inventory --attach` | |
| `settings` | A composite configuration file (parent of its field items); also a plain settings file packed whole | |
| `preferences` | Plain setting keys | |
| `permissions` | Permission, sandbox, approval and sign-in policy keys | |
| `environment` | Environment variable blocks (values redacted unless they are `${NAME}` references) | |
| `hooks` | Hook definitions (a settings key, or a hooks file) | yes |
| `mcp` | One MCP server entry per item | yes |
| `helper-command` | Keys that name a program the application runs | yes |
| `endpoint` | Keys that redirect model traffic | yes |
| `inline-instructions` | Instruction text held in a configuration key | |
| `plugins` | Plugin lists and marketplaces (not plugin code) | |
| `trust` | Per-project trust records (non-transferable) | |
| `credentials` | Sign-in files and secret stores (non-transferable) | |
| `plugin-data` | Installed plugin copies (non-transferable) | |
| `managed-policy` | Administrator policy folders found at fixed system paths (non-transferable) | |
| `backup`, `runtime` | Application state that is rebuilt (excluded) | |
| `link` | A symbolic link or junction whose target this inventory already reads (excluded) | |
| `other` | Included `unrecognized` entries, `--extra` files, unknown keys that the user included | |
| `unrecognized` | Inventory only; never in a sealed bundle | |
| `elicited-memory`, `decision`, `digest`, `probe`, `copied-instructions` | Records written by a model or copied by the user; always `elicited` | |

Rules and default entries of an adapter may use other category names; the table lists those that the shipped adapters and the code use.

## Scopes

| Scope | Meaning |
|---|---|
| `user` | A user-level root, attachments, extra files, elicited records |
| `project` | A project folder given with `--project`; also project-level MCP files |
| `local` | Project state not meant for version control (`CLAUDE.local.md`, `settings.local.json`, per-project MCP entries in the global state file) |
| `managed` | Administrator policy folders |

An item belongs to a project when its root is `project:N` or its `project_key` matches a project root's key. On the target, project and `local` items go to project-level places and need a project map entry (below).

## Fidelity classes and dispositions

| Disposition | Class | Assigned when |
|---|---|---|
| `verbatim` | A | A file is stored byte for byte (also each file of a tree) |
| `transformed` | B | A key is extracted from a composite file (secrets replaced); also the parent file of such keys, which has no payload |
| `semantic-change` | B | Never assigned by `pack`; accepted by the reader |
| `elicited` | C | A record written by a model or copied from a provider screen |
| `non-transferable` | D | The rule says the item cannot move, or a composite file could not be parsed (reason `cannot be itemised: ...`) |
| `excluded` | none | A rule excludes it, the user excluded it with a reason (any entry), or a session was not selected (`decided_by` `user`) |
| `merged-into`, `vendor-imported` | none | Never assigned by `pack`; accepted by the reader |
| `unrecognized` | none | Refused in a sealed bundle |

- Class A is the only class whose payload equals one source file. Class B payloads are re-serialised JSON. Class C text is unverified. Class D carries only a reason and an action.
- Conversions on the target (agent format, command to skill, MCP and hooks dialects) do not change the ledger. The plan marks such an operation with `semantic` true when the conversion lost or changed something, and lists the notes.
- `excluded` and `non-transferable` items must carry a reason; `decided_by` is `rule` or `user`.

## Target side: operations

`plan` visits each item with a payload in this bag in ledger order, except that instruction items whose role is not `root` come after all others. The first matching step decides.

| Step | Category | Operation |
|---|---|---|
| 1 | `elicited-memory`, `decision`, `digest`, `probe`, `copied-instructions` | `quarantine`: staging only, approved one by one with `promote`; a probe is a check question to ask the target assistant and `promote` refuses it |
| 2 | `memory`, `agent-memory` | `quarantine` |
| 3 | `session`, `prompt-history`, `attachment` | `archive`; a session is placed with `create` only under the conditions below |
| 4 | `skill` with a `group` | `hold` (invisible characters, invalid skill folder name, no place), `stage` (a file of the skill can run code), else `create` |
| 5 | `instructions` (files) | `hold` or `create` by role; imports only on the same harness |
| 6 | `command`, `agent`, `rules`, `output-style`, `keybindings`, `theme`, `workflow`, `plan` | convert if needed, then `hold` (no place or invisible), `stage` (runs code) or `create` |
| 7 | `mcp` field, when target and source both define an MCP format | `stage` the converted server entry; when both formats are the same, the entry is staged unchanged (all fields kept, no original archived) |
| 8 | `hooks`, when the target lists hook events | `stage` the converted hooks object |
| 9 | any item flagged executable, or category `hooks`, `mcp`, `helper-command`, `endpoint`, `workflow`, `exec-policy` | `stage` as it is |
| 10 | everything else | `hold` |

| Operation | Written to | Follow-up |
|---|---|---|
| `create` | The location the target loads | Becomes `skip` when an identical file exists there, `conflict` when a different one does |
| `skip` | Nothing | Recorded in the receipt |
| `conflict` | `STAGING/conflict/` | Merge by hand |
| `stage` | `STAGING/stage/` | Files that have a place in the target (skills, agents, commands, rules, workflows): `enable --item`. Configuration snippets: the user registers them |
| `quarantine` | `STAGING/quarantine/` | `promote --approve` |
| `archive` | `STAGING/archive/` | Kept as a copy; no harness reads it. An item converted for the target (agent, command to skill, MCP, hooks) also keeps its original, as packed, under `STAGING/archive/originals/` |
| `hold` | `STAGING/hold/` | The `How` column of `MANUAL.md` says what to do by hand |

Items with no operation: `excluded` items, `non-transferable` items (listed under "Recreate by hand"), itemised parents, and items whose payload is in the companion bundle.

A `quarantine` row states its reason: `written by a model or copied from a provider; needs your approval per item` for records, `memory files are never activated automatically` for memory files, and `a check question to ask the target assistant after integration; it is not promoted` for a probe. Suspicious-text kinds and blocking invisible characters are added as notes.

Causes of `hold` or of a downgrade from `create`:

- `the target has no place for CATEGORY at LEVEL level`, or no counterpart for the instruction role.
- `its project is not in the project map` (project-level item, no matching `--project-map` key).
- Blocking invisible characters in the item or, for a skill, in any file of the skill.
- Collision: two items map to one destination; the first in item order is placed, the later one is held (`collides with item ID at ...`).
- Destination leaves its root, crosses a link, or a file sits where a folder is needed.
- Unsafe path component in the bundle (path rules in `security.md`).
- Conversion failure, for example a TOML agent on Python older than 3.11.
- Malformed content: `its content is malformed (ERROR), so nothing was derived from it`, where ERROR is the Python error name.

Project map keys: one JSON object, with text values, from a source project (root id such as `project:1`, folder name, recorded path, or the `project_key`) to an existing target folder that is not a link.

Session placement (`create`) needs all of: `--place-sessions`, a target with a `sessions` entry (Claude Code only), item category `session` with a `rel`, source session format equal to the target's, no blocking characters, not executable, and a project found for the item. The file goes to `projects/KEY/REL` under the Claude Code home, where KEY is the target project path with every non-alphanumeric character replaced by a hyphen (at most 200 characters; a longer key sends the session to `archive`). Otherwise `archive`. An archived conversation in another format becomes a resumable session only through the `sessions` command, which writes a new file from its messages and leaves the archived copy unchanged (`integrate.md` step 8).

When source and target are the same harness id, no conversion runs: commands stay commands, agents are not converted, no frontmatter or import notes are made, and an imported file keeps its relative path under the same root only when its extension is `.md`, `.markdown` or `.txt`, no rule of the target adapter matches its path or any of its parent folders, and nothing marks it as able to run. Any other imported file is held with the reason `imported by X; put it where that import points, or edit the import`. Codex to Codex therefore holds prompt files, which a foreign source would turn into skills.

## Target adapter: claude-code

| Category | User level | Project level | Notes |
|---|---|---|---|
| `instructions` | `CLAUDE.md` (role root only) | `CLAUDE.md`, nested `CLAUDE.md`, `CLAUDE.local.md`, nested local, `.claude/CLAUDE.md` | Override roles from Codex: `hold` |
| `rules`, `command`, `output-style` | `rules/`, `commands/`, `output-styles/` | `.claude/` counterparts | `create`; `stage` if the file can run code |
| `skill` | `skills/NAME/` | `.claude/skills/NAME/` | `stage` as a unit when any file can run code |
| `agent` | `agents/*.md` | `.claude/agents/*.md` | TOML agents converted to Markdown |
| `workflow` | `workflows/` | `.claude/workflows/` | Always `stage` (category runs code) |
| `plan`, `theme`, `keybindings` | `plans/`, `themes/`, `keybindings.json` | `hold` | |
| `mcp` | `stage` as JSON (`claude mcp add-json`) | same | Converted from the TOML dialect when needed |
| `hooks` | `stage` as JSON | same | Events and handler types the target lacks are dropped and noted |
| `helper-command`, `endpoint`, `exec-policy` | `stage` as it is | same | |
| `permissions`, `environment`, `preferences`, `plugins`, `inline-instructions`, `settings`, `other` | `hold` | `hold` | |

## Target adapter: codex

| Category | User level | Project level | Notes |
|---|---|---|---|
| `instructions` | `AGENTS.md`, `AGENTS.override.md` | `AGENTS.md`, nested, override, nested override, `.claude/CLAUDE.md` mapped to `AGENTS.md` | `local` roles: `hold`. Note when over 32768 bytes or when `@path` imports remain |
| `skill` | `~/.agents/skills/NAME/` | `.agents/skills/NAME/` | Notes on frontmatter keys the target does not document |
| `command` | skill at `~/.agents/skills/NAME/SKILL.md` | `.agents/skills/NAME/SKILL.md` | Argument placeholders are not substituted; foreign sources only |
| `agent` | `agents/*.toml` | `.codex/agents/*.toml` | Markdown agents converted; frontmatter keys such as `tools` are dropped and noted |
| `mcp` | `stage` as TOML (`codex mcp add`) | same | |
| `hooks` | `stage` as JSON | same | Only `command` and `mcp_tool` handlers kept |
| `helper-command`, `endpoint`, `exec-policy` | `stage` as it is | same | |
| `rules`, `output-style`, `workflow`, `plan`, `theme`, `keybindings` | `hold` | `hold` | |
| `permissions`, `environment`, `preferences`, `plugins`, `inline-instructions`, `settings`, `other` | `hold` | `hold` | |

## Target adapter: generic

| Category | User level | Project level | Notes |
|---|---|---|---|
| `instructions` | `hold` | `AGENTS.md`, nested `AGENTS.md`, `.claude/CLAUDE.md` mapped to `AGENTS.md` | Override and local roles: `hold` |
| `skill` | `~/.agents/skills/NAME/` | `.agents/skills/NAME/` | |
| `command` | skill | skill | Converted as for Codex |
| `mcp`, `hooks`, `helper-command`, `endpoint`, `exec-policy` | `stage` as it is | same | No converter: the staged file is the ledger payload |
| everything else | `hold` | `hold` | |

Claude Science has no `places` entry and cannot be a target. Its sessions are `archive`, its settings file and rebuilt environments are `hold`.

End of file: migrator 1.1.0, references/state-taxonomy.md, 183 lines.
