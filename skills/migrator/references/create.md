# Create a migration bundle

Source-side procedure for tier 1 (shell and Python). Run every command from the skill folder. Replace `python` with the interpreter found by the tier test in `SKILL.md`. Placeholders: `WORK` is a local working folder outside every harness folder, `OUT` the output folder, `NAME` the bundle name, `FP` a fingerprint, `DIR` the elicited records folder.

## 1. State mode and tier, ask the scope

Say "Mode: create. Tier: N." Then ask, and wait for the answers:

1. Should user-level state be included (instructions, skills, agents, commands, settings, memory of the harness)?
2. Which project folders should be included? Their own instruction files, skills and settings come along.
3. Which sessions should travel: none, all, or a selection? Sessions go into a separate sessions bundle.
4. Where should the bundle be written? It must be a local folder that is not synchronised, not inside a git work tree and not inside a harness folder.
5. Is model-held state wanted: memories the assistant or the provider keeps, decisions, handoff digests of open work? If yes, follow `elicitation.md` before step 6.

## 2. Pick the harness

```text
python -I scripts/migrator.py adapters
```

Each adapter prints its id, name, `[status; source and target]` and one line per root: `root ID PATH (how it was resolved, present or absent)`. Resolution order: `--root ID=PATH`, then the harness's own environment variable (for example `CLAUDE_CONFIG_DIR`, `CODEX_HOME`), then the documented default. Show the user the roots of the chosen harness and ask whether they are the folders the harness really uses. If not, pass `--root ID=PATH` to `inventory`; `ID` must be a root id of that adapter, or the command fails with `--root names a root that the ADAPTER adapter does not have: ID (it has: ...)`.

A harness without an adapter uses `generic` with `--no-user`, `--extra FILE` for single files (exported instructions, notes) and `--attach LABEL=PATH` for exported files or folders. `LABEL` may hold letters, digits, dot, underscore and hyphen; without a valid label the file or folder name is used. `--attach` fails for a link, a path that does not exist, or anything that is neither a regular file nor a folder.

## 3. Inventory

```text
python -I scripts/migrator.py inventory --harness ID --project DIR --out WORK/inventory.json --review-template WORK/review.json
```

`--project`, `--extra`, `--attach` and `--root` may be repeated. `--no-user` skips the user-level roots. `--follow-links` is described below. The command never overwrites: an existing output file stops it with `refusing to overwrite an existing file`; choose new file names.

It prints the harness and adapter status, the adapter's notes, each root (`MISSING` when absent), a count per `action / category`, the number and size of session entries, warnings, and the entries that need a decision (the first 200; the rest are in the inventory file). Relay every `note:` and `warning:` line. Common warnings: a root does not exist; a second copy of a root exists under `HOME`; TOML configuration is listed as non-transferable on Python older than 3.11; running inside WSL; an `@path` import was not found; links that are not followed (below).

The inventory file lists every entry with its `key`, `origin`, `action`, `category` and size. Session entries have `"action": "session"`; list them for the user (origin and size) so that the user can choose. `pack` scans again with the options recorded in the inventory file, `--follow-links` included.

Symbolic links and junctions are never followed silently:

- A link found while sweeping a root or a project is an unrecognized entry. The pending list shows `KEY (points to TARGET): symbolic link or junction; it is not followed. Exclude it, or run inventory with --follow-links`.
- A link whose target the same inventory already reads is excluded by itself (category `link`, reason `link to a path that this inventory reads in place`).
- `--follow-links` replaces each other link by what it points to, read as part of the folder that holds the link, and prints `warning: the link KEY was followed; what it points to is read as part of that folder`. Links met inside followed content are handled the same way; a target that was read once is not read again, so cycles end. A link whose target does not exist stays pending.
- The search for nested instruction files does not enter linked folders and warns: `the search for nested instruction files in PROJECT did not enter N linked folder(s); instruction files behind them are not packed`.
- A link inside a tree entry or an attached folder is not an entry of its own. It is counted and reported as `KEY holds N link(s); they are not followed and what they point to is not packed` or `the attached folder LABEL holds N link(s); ...`. Tell the user; what such a link points to travels only if the user moves it into the folder or attaches it.

## 4. Record the user's decisions

The template written by `--review-template` lists every pending entry: one that no adapter rule describes (unknown files and folders, unknown configuration keys, links, folders that cannot be listed) or that a rule marks for review. The review file looks like this:

```text
{
 "entries": {
  "KEY": {"decision": null, "reason": "", "what": "no rule of this adapter describes it"}
 },
 "findings": {}
}
```

Show the user every entry: key, size, the `what` text, and the content when the user asks. Ask include or exclude for each. Write `"include"` or `"exclude"` and, for an exclusion, the user's own reason; an exclusion without a reason is refused. Never choose for the user and never fill entries in bulk unless the user gave one answer for a named group of entries.

- A device, pipe or socket is listed as an entry of kind `unreadable` with the reason `not a regular file (a device, a pipe or a socket), so it cannot be packed`; exclude it with a reason. Inside a folder that is packed as a whole it is skipped, and a warning says `KEY holds N device, pipe or socket file(s); they are not packed` (for an attached folder: `the attached folder LABEL holds N device, pipe or socket file(s); they are not packed`).
- A link or a folder that cannot be listed can only be excluded; including it fails at `pack`. For a link the other way out is `inventory --follow-links`.
- Any other entry of the inventory file can be excluded too, including one that an adapter rule packs or marks non-transferable. Add its `key` from the inventory file under `entries` with `"decision": "exclude"` and the user's reason; the item is recorded as `excluded`, decided by the user. `"include"` changes nothing for an entry that has a rule.
- A decision on a composite configuration file (a key without `#`) covers all its field entries; a decision on a field key (`KEY#POINTER`) covers that field; a decision on a tree entry covers every file in it.
- A decision other than `include`, `exclude` or null is refused for every key: `the review file gives N entries a decision that is neither "include" nor "exclude" (first: KEY); an entry that is not decided yet keeps null`. A null decision on a field entry falls back to the decision on its file. `entries` must be an object of objects and `findings` an object, or `pack` fails with `the review file needs an "entries" object with one object per entry, and a "findings" object`.
- A key with an `include` or `exclude` decision that is not in the inventory (a misspelt key, an entry that is gone) stops `pack`; correct it, or run step 3 again.
- `findings` holds accepted findings (step 7).

## 5. Model-held state

If the user wants it, write and review the records in `DIR` as described in `elicitation.md`. Only records the user has reviewed go into the bundle.

## 6. Pack

```text
python -I scripts/migrator.py pack --inventory WORK/inventory.json --review WORK/review.json --elicited DIR --session GLOB --out OUT --name NAME --tier N --source-ref REF
```

Sessions: omit both session options for none, use `--sessions all`, or repeat `--session GLOB`. A glob is matched against the entry's origin as listed in the inventory, ignoring case; `*` stays inside one path segment and `**` crosses segments. A Claude Code transcript and its folder of subagent files are two entries, and `--session "projects/KEY/SESSION*"` selects both. Unselected sessions are recorded as excluded with the reason `session data not selected for the sessions bundle`. With no session selected, no sessions bundle is written.

- `--name` defaults to `migration-YYYYMMDD`. It starts with a letter or digit, holds letters, digits, dot, underscore and hyphen, and has at most 71 characters. An existing `NAME-core.zip` stops the command with `refusing to overwrite`, and so does an existing `NAME-sessions.zip` when sessions are selected; such a refusal leaves no `.NAME-core.partial` build folder behind. `--name` is checked before the output folder is created, and a refused pack removes the output folder again if this run created it and it is empty.
- An entry that the review file includes (an unrecognized or review entry) is compared with what the inventory recorded: kind, file count, size and, for a single file, modification time. A difference stops `pack` with `N entries that the review file includes changed since the inventory (first: KEY); run inventory again and review them once more`. A file given to `--inventory` that the inventory command did not write is refused: `PATH is not an inventory file written by the inventory command`.
- A ledger that would hold a control character or a lone surrogate in any key or text value is not sealed: `the bundle ledger would hold a control character, or text that is not valid Unicode, at POINTER (TEXT). It comes from a file or folder name, a configuration key or an option; rename or correct it, then run inventory again`.
- `--tier` records the tier from step 1; `--source-ref` records the release tag or commit of this skill, if known.
- `--rung` (1 to 4, "how the skill was loaded") is recorded as given and not interpreted; omit it unless its meaning is known.
- Without `--elicited`, no model-held state is packed; without `--inventory`, only elicited records are packed (`chat.md`).

`pack` reads the files again when it runs, so a file edited after the inventory is packed in its current form. Ask the user to close the source assistant's sessions first. It verifies each sealed zip itself; if any check fails, the command ends with an error and no zip of that run is left in `OUT`. Success prints:

```text
core bundle: OUT/NAME-core.zip
  fingerprint: FP
sessions bundle: OUT/NAME-sessions.zip
  fingerprint: FP
items: N  (elicited N, excluded N, ...)
redacted values: N; accepted findings: N
The bundle is not encrypted. Move it yourself over a channel you trust; this tool never uploads it.
```

When the review file accepts finding ids that this pack did not raise, it adds `note: the review file accepts N finding(s) that this pack did not raise: IDS`. On Windows it adds that no owner-only mode was set. Values in fields that hold secrets are replaced by marks and listed in `REDACTIONS.md`, one row per mark:

- Environment values, headers, secret-named fields and secret command-line arguments become `<redacted:KIND>`. In an `args` list this covers the value after a secret-like flag, `NAME=value` environment assignments and header-shaped arguments (`security.md` has the exact forms); an address that cannot be parsed becomes `<redacted:malformed-url>`.
- In the url, httpUrl, serverUrl, base_url and baseUrl fields of configuration, credentials before the host become `<redacted:url-credential>` (`https://<redacted:url-credential>@host/...`), and every non-empty query value that is not a `${NAME}` reference becomes `<redacted:query-value>`.
- Source text that already holds a mark gets a row of kind `placeholder-in-source`, located at the item's pointer. Nothing was removed there; the source may hold a value that was redacted earlier.

## 7. Handle refusals

Every refusal exits with status 1 (a fault of the script ends with status 3 instead, see `verification.md`), prints one line starting `migrator:`, and nothing is sealed. Report the message, then act:

| Message begins with | Action |
|---|---|
| `N entries have no decision in the review file` | Return to step 4 for the listed keys. The message also appears for an exclusion without a reason. |
| `the review file decides N entries that are not in the inventory` | Correct the named key from the inventory file, or run step 3 again. |
| `the review file needs an "entries" object` | Repair the shape described in step 4. |
| `state changed since the inventory` or `... changed since the inventory; run inventory again` | Run step 3 again with new file names; carry the user's earlier decisions over only after the user confirms them. |
| `sealing is blocked by N finding(s)` | See below. |
| `refusing to write the bundle to OUT: it is inside a git work tree`, `... inside a folder that looks cloud-synchronised`, `... inside the folder named by %OneDrive%` | Ask for another folder. `--allow-unsafe-output` exists; pass it only if the user insists after hearing the reason. |
| `the output folder lies inside the inventoried root` or `... inside the attached folder` | Ask for another folder; there is no override. |
| `elicited records were rejected` or `no elicited records found in DIR` | Fix each listed line as described in `elicitation.md`. |
| `KEY cannot be read, so it cannot be included` | Ask the user to exclude it with a reason. |
| `KEY is a link, so it cannot be included as such` | Ask the user to exclude it with a reason, or run step 3 again with `--follow-links`. |
| `--name may contain` | Choose a name as described in step 6. |
| `refusing to overwrite PATH` | A bundle file or build folder of that name exists. Choose another `--name` or folder; delete nothing without the user's decision. |
| `nothing to pack` | Give `--inventory`, `--elicited` or both. |
| `an object is larger than its declared or permitted size` | A file over 2 GiB. Ask the user to exclude it with a reason. |
| `the core bundle failed its own verification, so nothing was kept` (or `the sessions bundle ...`) | Report the message. No zip remains in `OUT`. Fix the cause it names, then pack again. |

The blocked-seal message names three remedies and lists one line per finding (the first 100):

```text
ID  ORIGIN  line N  [DETECTOR]  entry KEY
```

For a record from `DIR` the entry reads `(elicited record)`. Show the user the id, origin, line, detector and entry. Never open the file to quote the matched value, and never repeat it. The user then chooses:

- Remove the secret at the source (for example, move it into an environment variable), then pack again. For an elicited record, edit or drop the record in `DIR`.
- Exclude the entry: add KEY under `entries` in the review file with `"decision": "exclude"` and the user's reason (step 4). This applies to any entry, also one that an adapter rule packs, and drops everything the entry holds. A record in `DIR` has no key to exclude.
- If the user confirms that the match is not a secret, record it as `"findings": {"ID": "reason"}` with the user's reason.

An accepted value travels unredacted, is listed in `COVERAGE.md`, and must be accepted again on the target. Never accept a real secret; secrets do not travel.

Detectors named `unscannable-zip`, `unscannable-gzip` and similar mark archives, whose content cannot be scanned. Prefer to extract the archive into a new empty folder and attach the folder; otherwise exclude the entry, or the user checks the archive and accepts the finding by id.

Invisible characters do not stop `pack`. They are looked for in text content and in any file with a text extension; UTF-16 text with a byte-order mark is read as text. Items with direction overrides, tag characters or variation selectors are flagged `invisible-block` in `COVERAGE.md`; zero-width and similar characters are flagged `invisible-note`. On the target, blocked items are held, withheld from chat notes and refused by `promote`. Tell the user which items are flagged and offer to clean them at the source and pack again.

Size limits: one file over 2 GiB stops `pack`; a bundle over 16 GiB unpacked or over 50,000 entries fails verification. A file over 4 MiB is still scanned for secrets and invisible characters, but its content is not inspected further: a Markdown skill, command, agent, rule or output-style file and a TOML agent are flagged executable with the reason `larger than 4194304 bytes, so its content was not inspected`, and a memory, memory file, record or digest is flagged `suspicious-text` with the kind `unchecked-large-text`.

## 8. Verify

```text
python -I scripts/migrator.py verify OUT/NAME-core.zip --fingerprint FP --gate
```

Expected output: `valid bag: core part of NAME, N items, N payload files`, `fingerprint: FP  (matches)`, `created DATE by migrator VERSION from HARNESS`, for a core bundle written with a sessions bundle `companion sessions bundle of the same migration: fingerprint FP`, then with `--gate` one `finding ID  ORIGIN  line N  [DETECTOR]` line per secret match (accepted ones included), one `invisible characters in ITEM: U+XXXX xN` line per blocked item, and `gate: N finding(s), N item(s) with blocking invisible characters, N executable-bearing item(s), N item(s) with suspicious text`. Run it for the sessions bundle with its own fingerprint.

## 9. Report coverage

`COVERAGE.md` and `REDACTIONS.md` are tag files inside the bundle. Print them with:

```text
python -I -c "import sys,zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))" OUT/NAME-core.zip NAME-core/COVERAGE.md
```

Report from `COVERAGE.md`: the count table by category and disposition, "Action needed on the target", "Excluded" with who decided, "Flags", "Accepted findings", "Warnings" and "Limits". "Flags" lists invisible-character and executable items only; items with suspicious text appear in the `gate:` count of step 8. Report from `REDACTIONS.md` each item, origin, location and kind; the values themselves are not stored and the user supplies them again on the target. State that the completeness of model-held state cannot be proven.

## 10. Transfer advice

Tell the user:

- The bundle is not encrypted and contains personal data: instructions, memories, transcripts, and the absolute paths of project folders and `--extra` files outside the home folder.
- Keep it out of synchronised folders, repositories, chat uploads and web tools. Use an external tool if it must be encrypted in transit.
- Give the fingerprint to the target side yourself, separately from the bundle (read it out, or type it into the target conversation). Never put it inside the bundle or the same archive.

## 11. Final report

Report the mode and tier; each bundle file with its fingerprint; counts by disposition; every entry the user decided and every accepted finding; redacted values; flagged items; checks that could not be run; and the location of `WORK` and `OUT`. Then give the user the sentence to say to the target assistant, with the fingerprint typed separately:

```text
Obtain and integrate the migration bundle at PATH. Its fingerprint is FP.
```

For a sessions bundle, add its path and fingerprint in the same way.

End of file: migrator 1.0.0, references/create.md, 183 lines.
