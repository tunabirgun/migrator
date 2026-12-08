# Security

Controls of `scripts/migrator.py`, what each one does and where it stops. The script imports no networking module and has no operation that edits or deletes an existing harness file; it creates new files only.

## Threat model

| Threat | Where it arises |
|---|---|
| A bundle is untrusted input: damaged, substituted, or built to attack the reader (zip bomb, path traversal, links, runnable content) | Target |
| A source tree holds secrets in settings, MCP entries, instruction files and transcripts | Source |
| Migrated text carries instructions meant for the assistant that reads it, openly or hidden in invisible characters | Target |
| Applying a bundle changes what the target runs or is allowed to do (hooks, permissions, MCP servers, skills with shell commands) | Target |
| Model-written notes are wrong, stale or planted | Both |

## Controls

| Control | Side | Effect |
|---|---|---|
| Secret detectors | Source, target | Finding blocks sealing, and blocks `plan` and `chat` |
| Archive and binary detection | Source, target | `unscannable-KIND` finding |
| Configuration redaction | Source | Secret values in composite configuration never enter the bundle |
| Invisible-character gate | Source (flag), target (block) | Item is held, not placed |
| Executable classification | Source (flag), target (block) | Item is staged, not placed |
| Suspicious-text flags | Source, target | Shown in the plan; never blocks |
| Fingerprint and manifests | Target | Refuse a changed or substituted bundle |
| Link handling | Source | A link is listed, never read silently; it is excluded, or followed only with `--follow-links` |
| Path rules and link refusal | Target | Refuse or hold unsafe destinations, and refuse links in bundles |
| Archive limits | Target | Refuse bombs and malformed archives |
| Exclusive-create writes | Both | No file is overwritten |
| Staging folder | Target | Everything that is not placed lands where no harness reads it |
| Before-and-after snapshot | Target | Undo the run if a guarded setting or runnable file changed |
| Plan digest | Target | `apply` refuses when inputs or target state changed since `plan` |
| Receipt and rollback | Target | Remove exactly what the tool created, if unchanged |

## Secret detectors

- Scan: every stored payload, in chunks, at pack time (`pack`) and again at integration (`verify --gate`, `plan`, `chat`). Matched values are never printed or stored; only detector name and line.
- Detector names: `private-key-block`, `aws-access-key-id`, `github-token`, `gitlab-token`, `anthropic-key`, `openai-key`, `google-api-key`, `slack-token`, `stripe-key`, `huggingface-token`, `npm-token`, `pypi-token`, `jwt`, `authorization-header`, `url-credential`, `assigned-secret`.
- The `url-credential` detector and the `remote-image` flag run in linear time, so a very long line cannot stall a scan, and a credential URL that follows a long run of letters is still found.
- `assigned-secret` matches a key name such as api key, secret, token, password or access key followed by an assigned value of 20 or more characters, and only reports it when the value mixes letters and digits and has a Shannon entropy of at least 3.5 bits per character.
- Archive detection: the first bytes of a payload are compared with the signatures of zip, gzip, zstd, xz, bzip2, 7z and rar, and a tar marker at offset 257. A hit is the finding `unscannable-zip` (or `-gzip`, `-zstd`, `-xz`, `-bzip2`, `-7z`, `-rar`, `-tar`) at line 0, because the contents are not opened. Office documents (`.docx`, `.xlsx`, `.pptx`) are zip files and raise it.
- Finding id: first 12 hex digits of the payload SHA-256, detector, line, joined by colons. Identical content under several items gives the same id.
- Acceptance: a finding is accepted by an entry `"findings": {"ID": "reason"}` in a review file; an empty or blank reason does not count. At pack time the file is `pack --review FILE`. At the target the user accepts again with `plan --review FILE` or `chat --review FILE`; the source's acceptances inside the ledger are advisory and are not trusted.
- A blocked seal prints `sealing is blocked by N finding(s). ...` with three remedies (remove the secret at the source, exclude the entry in the review file with a reason, or accept the finding with a reason) and one line per finding: `ID  ORIGIN  line N  [DETECTOR]  entry KEY`. A blocked plan prints `integration is blocked by N finding(s) in the bundle. ...` and the same lines without the entry. An accepted finding travels and is integrated as it is; an accepted archive has not been scanned.
- `verify --gate` lists findings and exits 0 even when it finds some. Only `plan`, `chat` and `pack` stop on them.
- A line longer than 8 MiB is cut for scanning; the last 4096 bytes before a cut are scanned again together with what follows, so a secret that lies across the cut is found.
- A file that starts with a UTF-16 byte-order mark is transcoded to UTF-8 before every content scan: secret detectors, the invisible-character scan and the line numbers work on the decoded text. UTF-16 without a byte-order mark is not transcoded; it is read as bytes, so its secrets and invisible characters are not detected.

## Invisible characters

The scan runs over the whole payload, in chunks, whatever its size, and decodes it as UTF-8 (UTF-16 with a byte-order mark is transcoded first). Counts per code point are recorded in the item's `invisible` field. The result counts for text content (no NUL byte in the first 8 KiB, or UTF-16 with a byte-order mark), for every field and elicited item, and for any file whose extension is a text type (`.md`, `.markdown`, `.txt`, `.rst`, `.json`, `.jsonl`, `.yaml`, `.yml`, `.toml`, `.csv`, `.tsv`, `.xml`, `.html`, `.htm`, `.css`, `.svg`, `.bib`, `.tex`) even when it holds NUL bytes. Other binary content is not judged.

| Level | Code points | Unicode block |
|---|---|---|
| Block | U+E0000 to U+E007F | Tags |
| Block | U+202A to U+202E, U+2066 to U+2069 | General Punctuation (directional embeddings, overrides, isolates) |
| Block | U+FE00 to U+FE0E | Variation Selectors |
| Block | U+E0100 to U+E01EF | Variation Selectors Supplement |
| Note | U+200B to U+200F, U+2060 to U+2064 | General Punctuation (zero-width and direction marks, word joiner, invisible operators) |
| Note | U+FEFF | Arabic Presentation Forms-B (byte order mark; not counted at the very start of a file) |
| Note | U+00AD | Latin-1 Supplement (soft hyphen) |
| Note | U+061C | Arabic (Arabic letter mark) |
| Note | U+180E | Mongolian (vowel separator) |
| Note | U+FE0F | Variation Selectors (emoji presentation selector) |

- Block level: flag `invisible-block` at pack. At the target the item is held (a session is archived instead of placed); a skill is held as a whole when any of its files has one; `promote` refuses the item; `chat` withholds it. `verify --gate` prints the code points and counts.
- Note level: flag `invisible-note` at pack only. The target gate does not record note-level characters, so they do not change any operation.

## Executable classification

An item is executable-bearing when any of these hold. Flag `executable` and a list of reasons are written at pack; the target recomputes them from the payload.

- A file whose extension is not on the inert list (documents, data, images, fonts, `.zip`, SQLite files, `.md`, `.txt`, `.json`, `.jsonl`, `.yaml`, `.toml`, `.csv`, `.xml`, `.html`, `.css`, `.pdf`, office and TeX files, and a few extensionless names such as `LICENSE` and `README`), or that starts with `#!`. Reason: `file type can be executed`.
- A Markdown file of category skill, command, agent, rules or output-style with frontmatter key `hooks`, `allowed-tools`, `shell`, `mcpServers` or `permissionMode`; a skill or command with an inline shell form (`!` followed by a backquoted command, or a fenced block opened with `!`).
- A TOML agent file with any key other than name, description, developer instructions, model and the reasoning and verbosity settings. Reasons `content that is not valid TOML` or `content this Python cannot inspect` apply when the file does not parse or Python is older than 3.11.
- A category of `hooks`, `mcp`, `helper-command`, `endpoint`, `workflow` or `exec-policy`.
- Content inspection (frontmatter, inline shell, TOML keys) covers payloads of at most 4 MiB. A Markdown skill, command, agent, rules or output-style file, or a TOML agent file, above that size counts as executable-bearing with the reason `larger than 4194304 bytes, so its content was not inspected`; other files above that size are judged by extension only.
- `executable-group` marks the other files of a skill that has an executable file (pack only).
- Effect on the target: `stage` (not placed); a skill is staged whole. `enable` activates it, after a hash check and snapshot comparison.

## Suspicious-text flags

Seven heuristic patterns: `url`, `shell-command`, `instruction-override`, `concealment`, `standing-order`, `encoded-blob`, `remote-image`. Pack and the integration gate apply them identically, to the categories `elicited-memory`, `decision`, `digest`, `probe`, `copied-instructions`, `memory` and `agent-memory`. Hits appear in the plan, in `MANUAL.md` and in `verify --gate` counts. They never block. Skill, instruction, rules and command text is not scanned for them. An item of those categories above 4 MiB is not scanned and carries the name `unchecked-large-text` instead.

## Configuration redaction

Applies only to field items taken from composite configuration files, before they are stored. Replacement text is `<redacted:KIND>`; each is listed in `REDACTIONS.md`.

| Kind | Trigger |
|---|---|
| `env-value` | A string under `env`, `environment` or `set`, unless it is a `${NAME}` reference. Inside an `args` list: the value of `NAME=value` after `-e` or `--env`, of `-eNAME=value` and `--env=NAME=value`, and of a bare `NAME=value` whose name looks secret; the argument becomes `NAME=<redacted:env-value>` |
| `header-value` | A string under `headers` or `http_headers`, unless a reference (a `Bearer`, `Basic` or `Token` prefix is allowed). Inside `args`: a header-shaped argument such as `Authorization: Bearer ...` whose name contains authorization, api-key, apikey, token, secret or cookie becomes `Name: <redacted:header-value>` |
| `secret-field` | A key whose name contains secret, token, password, passwd, api key, credential or authorization, with a non-reference string value |
| `argument` | An `args` element after a flag whose name contains key, token, secret, password, passwd, credential or auth, or the value part of `--flag=value` for such a flag |
| `url-credential` | User information (before the `@`) of a URL under `url`, `httpUrl`, `serverUrl`, `base_url` or `baseUrl`, or of an address among `args` (also as `--flag=ADDRESS`); the text becomes `<redacted:url-credential>@host` |
| `query-value` | Every non-empty query-string value of such a URL that is not a `${NAME}` reference; one mark per value |
| `malformed-url` | An address of those keys or of `args` that cannot be parsed; the whole text becomes `<redacted:malformed-url>` |
| `placeholder-in-source` | The source text already held a `<redacted:` mark that the script did not write; one row per such mark, so that marks and rows agree |

A `${NAME}` reference is kept in every case. Every mark has exactly one row in the ledger, and `verify` counts them. Keys that end in `env_var`, `env_vars`, `env_http_headers` or `_env` hold names, not values, and are kept. Secrets inside plain files are not redacted: they are findings. A redacted value is supplied again by the user on the target.

## Paths, links and locations

- Every relative path that comes from a bundle goes through one check and is refused, not repaired, when it is empty, absolute, contains a backslash, has an empty, `.` or `..` part, a part with leading or trailing space or a trailing dot, a Windows device name (CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM1 to COM9, LPT1 to LPT9, where the superscript digits one to three also count as digits; with or without extension), any of `< > : " | ? *` or a control character, or a part longer than 200 bytes. A refused path makes the item `hold`.
- A destination is built under its root and checked: no part may be a link, a file may not stand where a folder is needed, and the resolved parent must lie inside the root.
- The inventory does not follow symbolic links or Windows junctions. A link is an `unrecognized` entry with the reason `symbolic link or junction; it is not followed. Exclude it, or run inventory with --follow-links`, and the pending list shows `(points to TARGET)`. A link is recognised before any rule is tried, so a rule never covers one.
- A link whose target is read in place by the same inventory (the target is an entry, holds one, or lies inside a tree entry) is excluded automatically: category `link`, reason `link to a path that this inventory reads in place`.
- A review file may only exclude a link, with a reason. `include` for a link stops `pack` (`KEY is a link, so it cannot be included as such; ...`) and `include` for an unreadable entry stops it too (`KEY cannot be read, so it cannot be included; exclude it with a reason`); nothing is packed from a link target.
- `inventory --follow-links` replaces each remaining link whose target exists by what it points to, as part of the folder that holds the link, and does the same for links found inside that content. A target is followed once, which ends cycles; every followed link adds the warning `the link KEY was followed; what it points to is read as part of that folder`. What it points to is classified by the rules like any other content, also when it lies outside every root.
- Links inside a tree entry and inside an attached folder are counted, not followed, and warned about (`KEY holds N link(s); ...` for a tree entry, `the attached folder LABEL holds N link(s); ...` for an attached folder; both end with `they are not followed and what they point to is not packed`). Project folders list a link among their `dirs`, `files` or nested instruction files as a link entry.
- On Windows, only reparse points that stand for another path (symbolic links, junctions) count as links; cloud placeholders such as OneDrive files-on-demand folders are read as ordinary folders.
- At `plan`, when source and target are the same harness, a file imported by an instruction file keeps its relative path only if its extension is `.md`, `.markdown` or `.txt`, no rule of the target adapter matches its path or a parent folder, and nothing marks it as able to run; otherwise it is held (`imported by X; put it where that import points, or edit the import`).
- A device, pipe or socket is an `unreadable` entry that must be excluded; inside a folder packed as a whole it is skipped with a warning. `--attach` needs a regular file or a folder.
- `--attach` and `transcript` refuse a link given as an input. A project map entry must be an existing folder and not a link. Bags with link entries are refused.
- Unsafe locations: `pack --out` and the staging base are refused inside a git work tree, inside a folder whose name looks like a cloud-sync folder (OneDrive, Dropbox, Google Drive, iCloud Drive, Mobile Documents, CloudStorage, pCloud, Nextcloud, MEGA, Box, Syncthing), or inside the folder named by the `OneDrive`, `OneDriveConsumer` or `OneDriveCommercial` variable. Override with `--allow-unsafe-output` or `--allow-unsafe-staging`.
- `pack` also refuses an output folder inside an inventoried root or an attached folder, and `plan` refuses a staging folder inside any adapter's root folder.

## Writes

- Every new file is opened for exclusive creation; an existing file stops the command (`refusing to overwrite`). This covers the inventory, bundles, plans, transcripts, staged files and placed files.
- `apply` creates files and folders only, and records each in the receipt. It never edits or deletes an existing file.
- Exception: `enable`, `promote` and `rollback` rewrite `receipt.json` in place.
- On POSIX, the script sets the process umask to 077, so every file and folder it creates (bundle, build folder, staging folder, files placed in the target) is owner-only. On Windows nothing changes: files inherit the folder's access rules.
- Names, titles, times and record fields from a bundle, a record or a transcript that the tool writes outside a code fence (readable plan copy, `MANUAL.md`, promoted skill files, chat notes, transcript views and `INDEX.md`) are written as bounded one-line text; control characters in table cells become spaces. Message text in a transcript view keeps its lines: every line-ending character becomes a line feed and a line that looks like one of the tool's own message headings is escaped. Ledger text with control characters is refused (`bundle-format.md`).

## Staging folder

- Location: `--staging DIR` (default `~/.migrator/imports`), then a folder named by the 20 hex digits of the fingerprint.
- Sub-folders: `stage`, `quarantine`, `archive`, `hold`, `conflict`. Files at its top: `receipt.json`, `MANUAL.md`.
- No harness reads it. File names there are `ID-NAME` with unsafe characters replaced; a name clash gets an extra folder named by the item id. Staged skills keep their layout under `stage/skills/NAME/`, sessions their project folder key under `archive/`, and the originals of converted items sit under `archive/originals/`.

## Snapshot, digest and rollback

- Snapshot: before and after `apply` and `enable` (`promote` and `rollback` take none), the script hashes the guarded files of every adapter and of every mapped project: settings files, hooks files, the MCP and permission pointers inside the global state file, and every runnable file inside the guarded folders (skills, agents, commands, workflows, rules, output styles, hooks). The roots of the target adapter are all guarded, file roots included, at the locations that `--root` overrides give; the roots of the other adapters are guarded at their default or environment-variable locations. Any changed setting, or any runnable file that is new or changed (except the ones `enable` was asked to place), fails the run, which is undone.
- Plan digest: SHA-256 of the operations and the inputs of `plan`. `apply` checks that the plan file holds `inputs`, re-runs the whole verification, gate and plan from them, looks for an existing receipt, and only then refuses when the digest differs. The operations stored in the plan file are not used. It is not a signature: anyone who can edit the plan file can recompute it. It shows that bundle, options and target state have not changed since the plan was shown. The receipt stores the plan inputs; `enable` and `promote` plan again from them, verify the bundle against the fingerprint stored there, and do not compare the digest. The bundle, the project map and the review file are therefore read again from their recorded paths.
- Rollback: reads the receipt only, removes each file that `apply`, `enable` and `promote` placed in the target only when its hash still equals the recorded one, then removes folders the run created when they are empty. Changed files and non-empty folders are kept and reported as `kept: PATH (...)`. Without `--purge-staging` staged copies stay and the receipt is marked rolled back, after which `apply`, `enable` and `promote` refuse; with it the staged copies and the receipt are removed and the staging folder is removed when empty.

## Not protected

- The bundle is not encrypted. Anyone who holds the file can read every stored item.
- The manifests and the fingerprint prove integrity, not authorship. A forger who controls the channel can send a bundle and its fingerprint. Obtain the fingerprint by a second route.
- The fingerprint has 80 bits and is not covered by any signature. The script itself is not verified.
- Pattern-based secret detection misses secrets that have no recognised shape, are split, encoded or kept in binary or compressed files, and secrets in UTF-16 text that has no byte-order mark.
- Invisible characters in UTF-16 without a byte-order mark, in binary files with a non-text extension, look-alike characters and formatting characters outside the listed ranges are not detected.
- Redaction covers composite configuration only.
- Elicited text is unverified. The `reviewed` flag is the user's own statement, and the suspicious-text patterns are heuristics.
- Instruction, skill, rules and command text is copied as it is and loaded by the target as instructions. Only the blocking characters and executable classification stand between a hostile instruction and the target.
- Payloads above 4 MiB are not inspected for frontmatter, inline shell, TOML keys or suspicious text. Markdown and agent TOML of the executable-capable categories are staged as a precaution; other files above that size are judged by extension, and secret, archive and invisible-character scans still cover the whole file.
- The adapter folder decides where files are written and is trusted. Adapter files are checked for structure on load (`adapter-schema.md`), not for what their places, guards or rules do.
- Pack and the snapshot see only what is on disk at that moment; a process that writes guarded files during a run causes a refusal or goes unseen.
- Nothing compares the `companion` fingerprint, which `verify` and `plan` print for a core bundle, with the sessions bundle.
- Transcript text is data and may contain instructions; `transcript` labels its output as quoted history.
- A placed or converted session is read by the model as its own earlier conversation once the user resumes it, so its text acts with the weight of history, not of a quoted record. `sessions` therefore writes only after `--confirm`, refuses conversations with blocking invisible characters, writes tool calls and results as labelled text and never as executable tool blocks, and opens each session with a note that names its origin. Resume only sessions whose source the user trusts.

End of file: migrator 1.1.0, references/security.md, 155 lines.
