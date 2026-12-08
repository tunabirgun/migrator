# Bundle format

A migration bundle is a BagIt 1.0 bag (RFC 8493) stored as a zip file. This file describes what `pack` writes and what `verify`, `plan`, `apply` and `chat` accept. Format identifier `migrator-bundle`, format version `1.0`.

## Layout

```text
NAME-core.zip
  NAME-core/
    bagit.txt
    bag-info.txt
    bundle.json
    COVERAGE.md
    REDACTIONS.md
    manifest-sha256.txt
    manifest-sha512.txt
    tagmanifest-sha256.txt
    tagmanifest-sha512.txt
    data/objects/SHA256-OF-CONTENT
```

- `pack` writes `NAME-core.zip`, and `NAME-sessions.zip` when session files were selected. `NAME` is `--name`, default `migration-YYYYMMDD`.
- The top folder is the file name without `.zip`. It must match a letter or digit followed by letters, digits, dot, underscore or hyphen, at most 80 characters in all. `pack` tests `NAME-sessions` against that pattern, so `NAME` may have 71 characters (`--name may contain letters, digits, dot, underscore and hyphen (at most 71 characters)`).
- Entries are deflated, except that a member that deflates beyond half of the expansion ratio (more than 100 to 1) is stored uncompressed, so that `pack` does not fail on large, highly compressible content and every bundle it writes stays within the reader's limit. Tag files come first in name order, then payload objects in name order. There are no folder entries.
- The build happens in `.NAME-core.partial` beside the output, then a `.zip.partial` file is renamed to the final name. Neither is left behind on success. `pack` then runs `verify` on each sealed zip and compares its fingerprint with the one just computed; on any failure of the run, this check included, no zip of the run is left behind (`the KIND bundle failed its own verification, so nothing was kept: ...`). Zip entry timestamps are not covered by any manifest.
- A folder holding the same files (an extracted bundle) is accepted wherever a bundle path is expected. The same entry rules apply; the folder name is not checked.

## BagIt files

| File | Content |
|---|---|
| `bagit.txt` | Exactly `BagIt-Version: 1.0` and `Tag-File-Character-Encoding: UTF-8`. The reader converts CR and CRLF to LF, then requires equality, so extra lines are refused. |
| `bag-info.txt` | `Bagging-Date` (date of `created`), `Payload-Oxum` (total bytes of the unique objects, a dot, their count), `Bag-Software-Agent` (`migrator VERSION`), `External-Description` (`Assistant state migration bundle (core)` or `(sessions)`). The reader hashes it but does not parse it and does not compare `Payload-Oxum`. |
| `bundle.json` | The ledger, described below. UTF-8 JSON, sorted keys, one-space indent. |
| `COVERAGE.md` | Report: items by category and disposition, items needing action on the target, excluded items, flags (invisible characters, executable content and suspicious-text), accepted findings, warnings, limits. Regenerated from the ledger; never parsed. |
| `REDACTIONS.md` | Report: one row per removed value (item, origin, location, kind, action). States that no value, prefix or hash of a removed value is stored. Never parsed. |
| `manifest-sha256.txt`, `manifest-sha512.txt` | One line per payload object: lower-case hex, two spaces, `data/objects/NAME`. Sorted by object name. |
| `tagmanifest-sha256.txt`, `tagmanifest-sha512.txt` | One line per tag file, same line form: `COVERAGE.md`, `REDACTIONS.md`, `bag-info.txt`, `bagit.txt`, `bundle.json`, `manifest-sha256.txt`, `manifest-sha512.txt`. A tag manifest does not list itself or the other tag manifest. |

- These nine files are the only tag files. There is no probes file, no `fetch.txt` and no tag folder. Probes are ledger items of category `probe` whose payload is a JSON record. Any other entry name fails with `unexpected entry in the bag`.
- Both algorithms are mandatory. A missing file fails with `missing from the bag: ...`.
- Manifest reader: a line is hex digits, spaces or tabs, then a path; hex case is ignored; a malformed line or a repeated path is an error. The path set of a payload manifest must equal the set of `data/` files, and the path set of a tag manifest must equal the tag files present.

## Payload objects

- Path: `data/objects/` plus the 64 lower-case hex digits of the SHA-256 of the content. No extension, no other folder under `data/`.
- Content-addressed: identical content is stored once per bag, so several items can share one payload.
- The name must equal the SHA-256 of the content and the SHA-512 must match `manifest-sha512.txt`.
- An object that no item of the bag's own `kind` references is an error (`payload ... is not referenced by any item`).
- Object content by item kind: a file item stores the file bytes; a field item stores `{"pointer": ..., "value": ...}` with secrets replaced (see below); an elicited item stores a JSON record (memory, decision, probe) or Markdown text (digest, copied instructions).

## Ledger (`bundle.json`)

| Field | Type | Meaning |
|---|---|---|
| `format` | string | `migrator-bundle`. Anything else is refused. |
| `format_version` | string | `MAJOR.MINOR`, now `1.0`. |
| `kind` | string | `core` or `sessions`: which bag this file is. |
| `name` | string | Bundle name; both bags share it. |
| `created` | string | UTC `YYYY-MM-DDTHH:MM:SSZ`. The `SOURCE_DATE_EPOCH` environment variable replaces the clock when set. |
| `tool` | object | `name`, `version`, `source` (from `--source-ref`, else null), `tier` (`--tier`, 1 to 4, else null), `load_rung` (`--rung`, 1 to 4, else null). Recorded as given, not interpreted. |
| `source` | object | `harness` (adapter id, or `chat` when no inventory was given), `adapter_status`, `platform` (`sys.platform`), `roots` (list), `formats` (object of strings, copied from the adapter). |
| `items` | list | One entry per thing found. |
| `redactions` | list | One row per removed value. |
| `warnings` | list of strings | Inventory warnings. Not validated on read. |
| `accepted_findings` | list | Every secret or archive finding, with the reason given at pack time. |
| `summary` | object | `items` (count) and `by_disposition` (map of counts); both must equal the recomputed values. |
| `companion` | null or object | In the core ledger when a sessions bag exists: `{"kind": "sessions", "fingerprint": ...}`. Null in the sessions ledger. When present, `kind` must be `core` or `sessions` and `fingerprint` must be five groups of four hexadecimal digits; otherwise `bundle.json: the companion field is malformed`. |

No key or text value of the ledger may hold a control character (C0 or C1 controls, U+2028, U+2029) or a lone surrogate: `verify` refuses such a bundle, and `pack` refuses to seal one (a file name that is not valid Unicode is written into the inventory file as a JSON escape and is refused the same way). Review reasons, accepted-finding reasons and warnings are stored as one line: control characters become spaces and runs of spaces collapse.

Both ledgers carry the same `items`, `redactions` and `accepted_findings`; only `kind` and `companion` differ. An item's `bundle` field says which bag holds its payload.

`source.roots` rows: `id`, `scope`, `path` (`~/...` form when under the home folder, an absolute path, or a parenthesised description such as `(attached: LABEL)`), `resolved_by` (`command line`, `default`, `environment variable NAME`, `import`), `exists`; project roots add `name`, `repository` (git `origin` URL with credentials removed, or null) and `project_key`.

### Item fields

| Field | Type | Meaning |
|---|---|---|
| `id` | string | `iNNNNN`, unique in the ledger; 1 to 32 letters, digits, underscore, hyphen. |
| `root` | string | Root id (`user`, `global`, `project:1`, `extra`, `attached:1`, `managed`, adapter root ids) or `elicited`. Required, non-empty text. |
| `origin` | string | Path below the root with `/` separators; project entries carry their folder prefix (`.claude/skills/x/SKILL.md`). A field item shows the file that holds it. Required, non-empty text. |
| `kind` | string | `file`, `tree` (excluded or non-transferable directory), `field`, `link` (an excluded link), `unreadable` (an excluded entry that could not be read), `record` (elicited). Required, non-empty text. |
| `category` | string | See `state-taxonomy.md`. Required, non-empty text. |
| `scope` | string or null | `user`, `project`, `local`, `managed`. |
| `bundle` | string | `core` or `sessions`. |
| `disposition` | string | Text; see `state-taxonomy.md`. Anything else, and `unrecognized`, is refused in a sealed bundle. |
| `class` | string or null | `A` to `D`, fixed by the disposition. |
| `flags` | list of strings | Any of `redacted`, `executable`, `executable-group`, `invisible-block`, `invisible-note`, `suspicious-text`. Advisory: the target recomputes the gates. `redacted` must be present exactly when redaction rows name the item. |
| `payload` | string | `data/objects/SHA256`. Present for verbatim, elicited and field-transformed items; required for verbatim and elicited. |
| `sha256`, `size` | string, integer | Hash and byte count of the payload. `payload` must equal `data/objects/` plus `sha256`. |
| `reason` | string | Required for `excluded` and `non-transferable`; also set on itemised parents and field items. |
| `decided_by` | string | `rule` or `user` on excluded and non-transferable items. |
| `action` | string | On `non-transferable` items: what the user does on the target. |
| `pointer` | string | JSON Pointer (RFC 6901 escaping) of a field inside its file. |
| `name` | string | Key of a field item, or the record id of an elicited item. |
| `group`, `rel` | string | `group` is the skill folder; `rel` is the path inside the group (or inside the rule's stripped prefix). `rel` must be the tail of `origin`; for a skill, `group/rel` must equal `origin`. |
| `role` | string | Instruction role: `root`, `local`, `config-dir`, `nested`, `nested-local`, `override`, `nested-override`, `import`. |
| `project`, `project_key` | string | Project root id; folder key of the source project. |
| `imported_by` | string | Entry key of the file whose `@path` import led here. |
| `files` | integer | File count of a tree. |
| `executable` | list of strings | Reasons, when `executable` is flagged. |
| `invisible` | object | `block` and `note` (maps from `U+XXXX` to count) and `first_line`. |
| `suspicious` | list of strings | Names of the suspicious-text patterns that matched. |

Fields `pointer`, `name`, `group`, `role`, `project`, `project_key`, `rel`, `reason`, `action` and `imported_by` must be text when present; the reader checks this.

### Redaction rows and accepted findings

- Redaction row: `item`, `origin`, `pointer`, `kind`, `action` (`supply this value again on the target`); the first four must be text. Kinds: `argument`, `env-value`, `header-value`, `secret-field`, `url-credential`, `query-value`, `malformed-url` (an address that cannot be parsed), `placeholder-in-source`. The payload holds `<redacted:KIND>` in place of the value. In a URL the user information becomes `<redacted:url-credential>` before the `@`, and each non-empty query value that is not an environment reference becomes `<redacted:query-value>`; each mark has its own row. A mark that the source text already held gets a `placeholder-in-source` row.
- `verify` counts `<redacted:` marks in the payload of every field item and of every item flagged `redacted` (when the bag holds its payload) and requires the count to equal the item's row count. `redacted` must be present exactly when rows name the item.
- Accepted finding: `id`, `item`, `origin`, `detector`, `line`, `reason`. The id is the first 12 hex digits of the payload SHA-256, the detector name and the line, joined by colons; `line` is 0 for archive findings.

## Core and sessions bundles

- The core bag holds everything except session transcripts. The sessions bag holds items of action `session` that `--sessions all` or a `--session GLOB` pattern selected. Patterns match the item origin and follow the glob rules in `adapter-schema.md`.
- Session entries that were not selected become `excluded` items with `decided_by` `user` in both ledgers.
- No sessions selected: only the core bag is written.
- The sessions bag is sealed first. The core ledger records its fingerprint under `companion`. `verify` of the core bundle prints it as `companion sessions bundle of the same migration: fingerprint FP`, and `plan` of the core bundle adds it to a note (`Its fingerprint is FP.`). No command compares that value with the sessions file; compare the two fingerprints by hand. The fingerprint to pass for the sessions bundle comes from the user, not from these lines.
- `plan` and `apply` work on one bag at a time. Items whose payload sits in the other bag produce a note, not an operation.

## Fingerprint

- Value: SHA-256 of the bytes of `tagmanifest-sha256.txt`, hex-encoded, first 20 digits, shown as five groups of four joined by hyphens (`xxxx-xxxx-xxxx-xxxx-xxxx`).
- It covers every tag file (so the ledger and the object manifests) and through them every payload object. It does not cover zip metadata.
- Comparison ignores only case, spaces and hyphens. Any other character, including a stray punctuation mark, makes the comparison fail.
- `pack` prints it as `fingerprint:` under each `core bundle:` or `sessions bundle:` line. `verify` prints it for any bundle.
- Twenty hex digits are 80 bits, enough to detect substitution or damage, not a signature.

## Limits enforced on reading

| Limit | Value | Result |
|---|---|---|
| Entries in the archive | 50,000 | refused |
| One payload object, declared | 2 GiB | refused |
| One tag file | 256 MiB | refused |
| Total unpacked size | 16 GiB | refused |
| Expansion ratio | 200, applied once the total exceeds 16 MiB | refused |
| Object larger than its declared size when hashed | declared size | `an object is larger than its declared or permitted size` |
| Encrypted entry | any | refused |
| Symbolic-link entry (Unix mode in the zip) | any | refused |
| Name outside `data/objects/HEX` and the nine tag files | any | `unexpected entry in the bag` |
| Repeated name | any | `duplicate entry in the bag` |
| More than one top-level folder | any | refused (see below) |
| Junk names (`__MACOSX/`, `.DS_Store`, `Thumbs.db`, `desktop.ini`, `._*`) | any | ignored and listed by `verify` |

A second top-level folder usually fails first on the unexpected-entry rule. In a folder bag, a link to a folder is refused and a link to a file is skipped, which then shows up as a missing file.

## Versions

- `format_version` `MAJOR.MINOR`: the reader accepts the same major and a minor not above its own. Anything else stops with a message to load the matching release.
- The tool version is in `tool.version` and `bag-info.txt`. Adapter files have their own `schema` number (`adapter-schema.md`).

## Project rules beyond the BagIt structure

The structure above (declaration file, payload under `data/`, payload manifests, tag manifests, `bag-info.txt`, validity as completeness plus matching checksums) follows RFC 8493. These rules are this project's own:

- The zip container, the single top-level folder and its name pattern.
- Both algorithms and both tag manifests are required; the exact `bagit.txt` text; `bag-info.txt` required.
- Only `data/objects/SHA256` payload names and only the nine tag files.
- The ledger, its validation, the limits and the junk-name list.
- The fingerprint.

End of file: migrator 1.1.0, references/bundle-format.md, 164 lines.
