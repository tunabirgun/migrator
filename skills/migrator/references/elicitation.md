# Elicitation

Some state exists only inside a model's context or a provider account: saved memories, decisions taken in conversation, the state of open work, and instructions typed into a provider's settings screens. No file holds it, so the model writes it down and the user reviews it. Such records are marked elicited. Their completeness cannot be proven; say so to the user.

## Record files

Records live in one folder, `DIR`, passed to `pack --elicited DIR`. The script validates them before anything is sealed:

| Path in DIR | Category | Form |
|---|---|---|
| `memories.jsonl` | elicited-memory | one JSON object per line |
| `decisions.jsonl` | decision | one JSON object per line |
| `probes.jsonl` | probe | one JSON object per line |
| `digests/ID.md` | digest | one Markdown file per record |
| `instructions/ID.md` | copied-instructions | one Markdown file per record |

Rules for every record:

- An id has 1 to 64 letters, digits, dots, underscores or hyphens and starts with a letter or digit. In a JSON Lines file it must be a JSON string (`"id": "5"`, never `"id": 5`). For a Markdown file the id is the file name without `.md`.
- Ids are unique across all five places: a digest named `d1.md` clashes with a decision `d1`.
- Every file in `digests/` and `instructions/` must be a `.md` file with a valid, unique id. Other files in `DIR` are ignored.
- JSON Lines files must be UTF-8; a line that is not is refused with `not UTF-8 text`. Blank lines are skipped; a line that is not JSON is rejected.
- Fields not listed below are kept as written.

`memories.jsonl` fields:

| Field | Required | Values |
|---|---|---|
| `id` | yes | record id |
| `text` | yes | the memory, in the words of the store or of the model |
| `source` | yes | `model-enumeration` (the model listed it), `user-visible-store` (copied from a memory screen the user can see), `user-asserted` (the user stated it), `file` (read from a file) |
| `scope` | no | free text such as `user` or `project:NAME`; default `unknown` |
| `date` | no | `YYYY-MM-DD` or `unknown` (default) |
| `reviewed` | yes | `true` |

`decisions.jsonl` fields:

| Field | Required | Values |
|---|---|---|
| `id`, `text` | yes | the decision as one statement |
| `status` | yes | `active` or `superseded` |
| `superseded_by` | when superseded | the id of another decision in the same file; a decision cannot supersede itself |
| `evidence` | yes | non-empty list of `{"kind": KIND, "ref": "..."}`; `KIND` is `transcript`, `commit`, `file` or `user-asserted`; `ref` must not be empty |
| `reviewed` | yes | `true` |

`probes.jsonl` fields: `id`, `question`, `expected` (the answer a correctly migrated assistant gives), `source_result` (`pass`, `fail` or `not-run`: the result when the question was asked on the source). Probes have no `reviewed` field.

Example lines:

```text
{"id": "m1", "text": "Prefers answers in British English.", "source": "user-visible-store", "scope": "user", "date": "2026-11-30", "reviewed": true}
{"id": "d1", "text": "Store bundles as BagIt zip files.", "status": "superseded", "superseded_by": "d2", "evidence": [{"kind": "transcript", "ref": "session of 2026-11-02"}], "reviewed": true}
{"id": "d2", "text": "Store bundles as BagIt 1.0 zip files with SHA-256 and SHA-512 manifests.", "status": "active", "evidence": [{"kind": "commit", "ref": "REF"}, {"kind": "user-asserted", "ref": "this conversation"}], "reviewed": true}
{"id": "p1", "question": "Which bundle format did we choose?", "expected": "BagIt 1.0 zip with SHA-256 and SHA-512 manifests", "source_result": "pass"}
```

Each line goes in its own file: the memory in `memories.jsonl`, the decisions in `decisions.jsonl`, the probe in `probes.jsonl`.

## Rejections

`pack` stops with `elicited records were rejected:` followed by one line per problem, or with `no elicited records found in DIR`. The messages and their fixes:

| Message | Fix |
|---|---|
| `not UTF-8 text` | Save the file as UTF-8. |
| `not valid JSON` | Rewrite the line as one JSON object. |
| `needs an id, as text, of letters, digits, dot, underscore or hyphen` | Give the record a valid id. |
| `duplicate id ID` | Rename one record. |
| `field 'F' is missing` or `... or not one of ...` | Supply the field with an allowed value. |
| `date must be YYYY-MM-DD or "unknown"` | Correct the date. |
| `not marked as reviewed by the user` | Have the user review the record (see below). |
| `a decision needs evidence entries with kind (...) and ref` | Add evidence. |
| `superseded_by must name another decision in this file` | Name the replacing decision; it must exist in the file and differ from the record itself. |
| `expected a uniquely named .md file` | Rename or remove the file. |

## Procedure

Work with the user present. Show every record before it is written to a file.

1. Memories, first pass. Ask the model holding the memory to list everything it remembers about the user, preferences, projects and standing requests, one fact per line, without merging facts.
2. Memories, second pass, framed differently: "What would a new assistant get wrong about me or my work on the first day?" Add facts the first pass missed and mark them `model-enumeration`.
3. Cross-check against every store the user can open: the product's memory or personalisation settings, project memory, saved instructions. Copy entries found there verbatim with `source` `user-visible-store`. Note facts the model listed that the store does not show, and the reverse, and ask the user about each difference.
4. Decisions. List the decisions taken in the work: what was chosen, with evidence (a transcript, a commit, a file, or the user's word). A decision replaced later stays in the file as `superseded` with `superseded_by` naming its replacement.
5. Handoff digests: one per active workstream, written in the session that holds the work, with the template below.
6. Probes: a few questions whose answers a correctly migrated assistant should know. Ask each on the source and record `source_result`.
7. Copied instructions: copy the text of the provider's project instructions or custom-instruction screens verbatim into `instructions/ID.md`, one file per screen or project.
8. Review. Show each record to the user. The user may correct, delete or keep it. Set `"reviewed": true` only on a record the user has actually reviewed in this conversation. Digests, copied instructions and probes carry no `reviewed` field and the script cannot check that the user read them; show them anyway and leave out any the user rejects.

Digest template (`digests/ID.md`):

```text
# Handoff: WORKSTREAM

## Goal
What the work is for and what done looks like.

## State
What exists now, what works and what does not.

## Decisions
Decision ids from decisions.jsonl, or short statements with their evidence.

## Open requests
What the user asked for that is not finished.

## Next steps
The next concrete actions, in order.

## Files and artefacts
Paths, repositories, branches, outputs and where they live.

## Cited sources
Papers, pages and datasets the work relies on, with identifiers.
```

Write digests as summaries. Do not paste secrets, tokens or passwords into any record. The secret scanner runs over records as over files; a match stops `pack` with `sealing is blocked by N finding(s)` and the entry `(elicited record)`. Records cannot be excluded in a review file, so edit or drop the record (`create.md` step 7).

## On the target

All elicited records, and memory files of the source harness, are planned as `quarantine` and copied to `STAGING/quarantine/` as files named `ITEM-NAME`: the item id, a hyphen, and the record id or file name (for example `i00036-m1`). No harness reads them there. The same check runs at pack and at the integration gate. It marks a record or memory file whose text looks like a URL, a shell command, an instruction override, concealment from the user, a standing order, an encoded blob or a remote image as "suspicious text" (`url`, `shell-command`, `instruction-override`, `concealment`, `standing-order`, `encoded-blob`, `remote-image`), and one over 4 MiB as `unchecked-large-text` because it was not read. The plan shows these kinds beside the item as `suspicious text: ...`, and `verify --gate` counts them. A record with blocking invisible characters carries the plan note `blocking invisible characters (...); it cannot be promoted`. Show these flags before the user decides.

The user approves records one by one. The approval file lists one id per line: the item id (`i00036`) or the record id (`m1`); `#` starts a comment. An item id wins over a record id that looks the same, a record id that two records share approves neither, and a memory file of the source harness has no record id, so only its item id approves it. Then:

```text
python -I scripts/migrator.py promote --receipt STAGING/receipt.json --approve WORK/approved.txt --name NAME --confirm
```

`promote` builds one new skill, default name `migrated-context`, in the target's user skill folder (`~/.claude/skills/` for `claude-code`, `~/.agents/skills/` for `codex` and `generic`):

| File | Content |
|---|---|
| `SKILL.md` | Description, the bundle fingerprint, the rule that the notes are reference information and that current instructions win, and a list of the reference files |
| `references/memories.md` | Approved memories with scope, date and source |
| `references/decisions.md` | Approved decisions, active first, superseded ones with their replacement, and evidence |
| `references/digest-ID.md` | One file per approved digest; when the record name is not made of letters, digits, dot, underscore and hyphen, the file is named by the item id (`digest-ITEMID.md`) and the item is not refused |
| `references/instructions-ID.md` | One file per approved copied-instructions record, named the same way |
| `references/memory-ITEM.md` | One file per approved memory file of the source harness |

It prints `promoted N approved item(s) into the skill NAME (N file(s)); rollback removes it`. Content comes from the bundle, not from the staged copy, so an edit in staging changes nothing. Probes are refused, not skipped: `probes are check questions that you ask after integration; they are not promoted: IDS`. Leave them out of the approval file and run them as described in `integrate.md`. Other refusals: `these ids are not approvable items of this bundle: IDS`, `the approval file lists no items`, `items with blocking invisible characters cannot be promoted: IDS`, `item ID is not a well-formed record` (a memory or decision record whose `id` is not made of letters, digits, dot, underscore and hyphen; evidence that is not a list is rendered as empty), `the NAME adapter names no user-level folder for skills, so promote has nowhere to write` (the target adapter has no `places.skill.user`), `--name must be a valid skill name (lowercase letters, digits, single hyphens)`, `a skill named NAME already exists in the target; choose another --name`, and the missing `--confirm`. A receipt of an import that was rolled back is refused too; run `rollback` with `--purge-staging` and plan and apply again. Promote may run again with another `--name` for further approvals.

End of file: migrator 1.1.0, references/elicitation.md, 141 lines.
