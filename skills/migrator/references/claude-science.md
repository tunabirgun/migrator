# Claude Science

Route from the Claude Science desktop app to another assistant or account. The worked example is Claude Code signed in to a different account, on the same or another computer. Placeholders: `WORK`, `OUT`, `NAME`, `DIR`, `FP`, `STAGING` as in `create.md` and `integrate.md`; `EXPORTS` is a new, empty local folder for files saved from the app.

## What to tell the user first

- The vendor's own route, at claude.ai/move-claude-science, copies chosen projects into Claude chat as classic projects, not into Claude Code. Its FAQ answers "Not yet" to whether Claude Science plugins work in Claude Code. If the user's goal is Claude chat, that route is the documented one.
- The app works until December 16, 2026 for Pro, Max, Ultra and Team plans and until January 8, 2027 for Enterprise. It is no longer offered for download. After access ends the work stays on disk but the app cannot open it, so digests (layer 1) and exports from the app's menus (layer 2) must be made before those dates.
- Moving work between organisations is subject to both organisations' data policies. The vendor's FAQ states that some organisations' work cannot be added to another and that a copy follows the settings of the account or organisation it is added to. Ask the user to check both policies before packing.
- Sessions cannot be resumed natively in Claude Code. They are continued by loading their context: a digest, a promoted note or a readable transcript view.

## Three layers, in decreasing reliability

| Layer | What it carries | Depends on the storage format |
|---|---|---|
| 1. Elicited digests and decisions | The state of each piece of work, written inside its session | No |
| 2. Exports from the app's menus | Per-session export file and downloaded artifacts | Only on the export's own format |
| 3. The app's data folder | Everything the app keeps, as an archived copy | Yes; undocumented |

Do layer 1 for every session that matters, add layer 2 where the app still opens, and add layer 3 as a complete archived copy.

## Layer 1: elicited records

In each Claude Science session that holds live work, ask the session for a handoff digest with the template in `elicitation.md` (goal, state, decisions, open requests, next steps, files and artefacts, cited sources), and for the decisions taken with their evidence. If a project has custom instructions, copy them verbatim into `instructions/ID.md`. If the app shows saved memory facts in its settings, copy what the user can see there as `user-visible-store` memories. The user reviews each record. Write the records into `DIR` as specified in `elicitation.md`.

## Layer 2: exports from the app

1. For each session: Session menu, Export session, Download. The result is a JSON file of the chat that lists the session's artifacts without their files; the app cannot load it on another computer, and its schema is not documented. Save the files into `EXPORTS/sessions`.
2. Download the artifacts of each project or session through the app's "Download artifacts" command (menu names as given in the app's documentation, not independently re-checked); it yields a zip archive. Extract each zip into a new, empty folder under `EXPORTS/artifacts`, so that every file is scanned. An attached zip is unscannable and stops `pack` with `sealing is blocked by N finding(s)`; the user then excludes its entry in the review file with a reason, or accepts its finding by id (`create.md` step 7).

## Layer 3: the data folder

The app keeps its data in `~/.claude-science` (`%USERPROFILE%\.claude-science` on Windows) unless `data_dir` in `config.toml` or the `--data-dir` flag points elsewhere. Conversations, artifacts, delegation configurations and workspace files sit in `orgs/<organization-id>/` as a local database plus files. The documentation names no database engine, no schema and no file names inside that folder. It warns not to move, rename or delete files inside the data folder by hand.

Quit the app before packing, so that its database is complete on disk. The `claude-science` adapter, status "documented, not tested on a live installation", reads the folder and never writes to it:

| Entry | Action |
|---|---|
| `orgs/*` | One session entry per organisation folder; packed into the sessions bundle only when selected |
| `config.toml` | Packed as settings |
| `rebuilt-environments` | Packed as other |
| `env` | Not transferable: an environment file that may hold tokens; the user sets the variables again |
| `bin`, `logs` | Excluded: program files and state the app rebuilds |
| anything else | Unrecognized; the user decides in the review file (starter environments, for example, are usually excluded with a reason) |

Inventory the data folder and the exports together. If the data folder was moved, add `--root data=PATH`; any other root id fails. A link inside an organisation folder or an attached folder is not followed and is reported as a warning (`create.md` step 3); a link directly in the data folder is a pending entry that the user excludes or reads with `--follow-links`.

```text
python -I scripts/migrator.py inventory --harness claude-science --attach session-exports=EXPORTS/sessions --attach artifacts=EXPORTS/artifacts --out WORK/inventory.json --review-template WORK/review.json
```

The output repeats the adapter's three notes (quit first, read only, undocumented format). Record the user's decisions as in `create.md` step 4, then pack with the organisation folders selected:

```text
python -I scripts/migrator.py pack --inventory WORK/inventory.json --review WORK/review.json --elicited DIR --session "orgs/*" --out OUT --name NAME --tier 1
```

Select every organisation folder with `orgs/*` or `--sessions all`, or one folder with `--session "orgs/ORG-ID"` (repeat the option for several). An unselected organisation folder is recorded as excluded with the reason `session data not selected for the sessions bundle`; with none selected, no sessions bundle is written.

To drop one organisation folder, leave it unselected, or add its key (`data:orgs/ORG-ID`, as printed in the inventory file) under `entries` in the review file with `"decision": "exclude"` and the user's reason. This also removes a folder that holds a secret finding or a file over 2 GiB. Accepting a finding is only for a false positive. A bundle over 16 GiB unpacked fails verification; check the folder size with the user first. Then verify, report and hand over as in `create.md` steps 8 to 11.

## On the target: Claude Code under another account

1. Verify and gate both bundles with the fingerprints the user supplies (`integrate.md` step 2). Findings accepted on the source must be accepted again in a target review file.
2. Plan and apply the core bundle:

```text
python -I scripts/migrator.py plan --bundle OUT/NAME-core.zip --fingerprint FP --target claude-code --review WORK/review.json --out WORK/plan-core.json
python -I scripts/migrator.py apply --plan WORK/plan-core.json --confirm
```

Elicited records go to `quarantine`; the attached exports to `archive`; `config.toml` and `rebuilt-environments` to `hold`, because Claude Code has no counterpart for them; `env` is listed under "Recreate by hand".
3. Plan and apply the sessions bundle the same way, with its own fingerprint and plan file. The organisation folder is archived to `STAGING/archive/ORG-ID/`, database file included. `--place-sessions` has no effect: the adapter's session format differs from Claude Code's transcript format, so the plan places nothing for resume. Step 4 writes the conversations as sessions instead.
4. Write the conversations as Claude Code sessions. Ask the user in which project folder they want to continue the work (an existing folder; sessions belong to the folder in which Claude Code is started). List first, then write after the user agrees:

```text
python -I scripts/migrator.py sessions --receipt STAGING/receipt.json --project PROJECT-DIR
python -I scripts/migrator.py sessions --receipt STAGING/receipt.json --project PROJECT-DIR --confirm
```

The command reads the archived copies with the reader described in step 5 and writes one session file per conversation to `projects/KEY/SESSION-ID.jsonl` under the Claude Code home. It prints a table with one row per conversation: source, number of turns, session id and status. The user continues a session with `claude --resume SESSION-ID` in PROJECT-DIR, or picks it from `claude --resume`; its title is the title of the source conversation. Exported session files (`Export session`, JSON) attached on the source are in `STAGING/archive/` of the core bundle's import; run the command with that receipt too. A conversation whose rows the reader does not recognise is not listed; say so to the user and use step 5 for it.

What a converted session holds: every user and assistant text in full and in order, with the times of the source; each tool call and tool result as a text record, uncut; system and tool messages labelled as such; images of user messages that are stored inline. What it does not hold: reasoning blocks, which are bound to the account and model that produced them, and attachments stored outside the message. The status column counts both, and the archived copy remains the complete record. The first entry starts with a note that states this. A conversation with blocking invisible characters is refused. Converted sessions are recorded in the receipt, and `rollback` removes those that were not continued since.
5. Render readable views from the archived copies:

```text
python -I scripts/migrator.py transcript STAGING/archive --out WORK/views
```

For JSON and JSON Lines files, the reader finds message objects by a role key (`role`, `sender`, `author` or `speaker`) whose value is a known role name (such as user, human, assistant, model, system, developer, tool) and a content key (`content`, `text`, `parts`, `body` or `value`), splits conversations by a session, conversation, thread or chat id (a record without that key joins the conversation of the record before it), and writes one Markdown view per conversation plus `INDEX.md`; the command prints `transcripts written: N view(s) from M file(s); index: PATH`. A tool call or tool result stored as a record of its own, without a role, is rendered as a message holding that block, and a `tool_calls` list on a message is rendered as tool calls, also when the message has nothing else. Tool input and output are cut at 2000 characters, each cut stated; `--tool-cap N` changes the limit and `--tool-cap 0` shows them in full (the view header then says `shown in full`). A line of message text that looks like one of the tool's own message headings (`## N. Role`) is escaped with a backslash; before that, every line-ending character in message text (CR, CRLF, vertical tab, form feed, U+0085, U+2028, U+2029) is turned into a line feed. No view is named `index`, because `INDEX.md` is the index: a source `index.json` gives `index-2.md`. A single input must be a regular file or a folder (`not a regular file or a folder: PATH`). Text from the sources that the command writes outside a code fence (headings, titles, index rows) is bounded one-line text, with control characters replaced by spaces in table cells.

A file that starts with the SQLite header is copied, with its `-wal` and `-shm` files, to a private temporary folder and opened there, so the archived copy is only read. Every table is dumped in full as `STEM.TABLE.rows.jsonl` with all columns, where STEM is the file's path inside the input folder with each run of other characters replaced by a hyphen (`ORG-ID/db.sqlite` gives `ORG-ID-db.TABLE.rows.jsonl`); tables whose names reduce to the same label get `-2`, `-3` appended (`STEM.TABLE-2.rows.jsonl`); rows that look like messages are rendered as views. JSON text in a cell is decoded; binary cells show only their size.

This reader is best effort: the app's schema is undocumented, so a database whose rows do not use those keys yields table dumps and no views. A file that starts with the SQLite header but cannot be read is listed in `INDEX.md` as `not read: cannot be read as a plain SQLite database (...)`; a database without that header, such as an encrypted one, is not opened and appears only in the closing line of `INDEX.md` that counts the files left out because they are not JSON, JSON Lines or SQLite. A JSON or JSON Lines file that holds no conversation gets the row `no conversation recognised in it`; one that cannot be parsed, an empty one and a file over 1 GiB get a `not read` row. A failure in one file does not stop the others, and the command prints each `not read` row. An input folder that contains the output folder, and an input that is a link, are refused.

The `.rows.jsonl` dumps hold raw data, possibly including values the gates would flag in other files; treat them as payload and keep them out of web tools.
6. Approve and promote the elicited records (`elicitation.md`), so that the digests become a skill Claude Code reads.
7. To continue a session, resume the converted session (step 4). Where no session could be written, start a new Claude Code session and ask it to read the promoted skill and the transcript view of that session. Upload no file anywhere.

## Both applications on one computer

When Claude Science and the Claude Code of the receiving account run on the same computer, no bundle is needed for the sessions. Quit Claude Science, then point the command at the exported session files or at the data folder:

```text
python -I scripts/migrator.py sessions EXPORT-FOLDER --project PROJECT-DIR
python -I scripts/migrator.py sessions EXPORT-FOLDER --project PROJECT-DIR --confirm
```

The source is only read. The command writes a record to `~/.migrator/sessions/` and prints the `rollback` command that removes the sessions it created. Exported session files are the more reliable input, because the format of the local database is not documented.

## From this Claude Code to the Claude Code of another account

Converted sessions are ordinary Claude Code session files. They move to another account or computer like every other Claude Code session: create a bundle from Claude Code with the sessions selected (`create.md`), and integrate it with `--place-sessions` and a project map (`integrate.md` steps 4 and 8). The files arrive byte for byte.

## Limits

- Session conversion was checked by resuming a converted synthetic conversation in Claude Code 2.1.330; it was not checked against data written by Claude Science, because the format of that data is not documented.
- The adapter is documented but not tested on a live installation; its rules come from the vendor's documentation of the data folder.
- The database engine and schema are undocumented, so the transcript views may be incomplete or empty. The archived copy keeps everything that was packed.
- Reasoning blocks are not carried into the views; the transcript reader leaves them out and states their size. The vendor's API documentation states that thinking blocks are tied to the account that produced them; whether that applies to Claude Code sessions is an inference, not a documented statement.
- The app's tool vocabulary differs from Claude Code's: according to the vendor's compliance documentation (not independently re-checked), the app calls connectors through a `repl` tool, while Claude Code names each tool. Tool calls in the views are history, not runnable steps.
- Claude Code stores transcripts as JSON Lines whose entry format is internal and changes between versions, so this route does not convert sessions into Claude Code transcripts. No vendor page found states that the app uses Claude Code's session format.

## Sources

- https://claude.com/docs/claude-science/get-started.md
- https://claude.com/docs/claude-science/manage-on-devices.md
- https://claude.com/docs/claude-science/command-line-settings.md
- https://claude.com/docs/claude-science/core-concepts.md
- https://claude.com/docs/claude-science/artifacts.md
- https://claude.com/docs/claude-science/migration-faq.md
- https://code.claude.com/docs/en/sessions.md
- https://platform.claude.com/docs/en/build-with-claude/preserved-thinking.md
- https://platform.claude.com/docs/en/manage-claude/compliance-sessions

End of file: migrator 1.1.0, references/claude-science.md, 136 lines.
