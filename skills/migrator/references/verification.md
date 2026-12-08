# Verification

What each check proves, what it leaves open, and which capability tier can run it. Tiers are those of `SKILL.md`: 1 shell with Python 3.9 or later, 2 shell without Python, 3 chat product with code execution, 4 chat product without code execution.

Every check that the script performs needs tier 1. At tier 3 the hashing can run in the code tool as `chat.md` describes; no other check is established there. At tier 4 nothing is verifiable and the reports must say so. The contract is no silent loss: these checks show that nothing recorded was dropped or altered on the way, not that the source was complete.

## Checks

| Check | Command or place | Proves | Does not prove | Tier |
|---|---|---|---|---|
| Elicited record validation | `pack --elicited DIR` | Records have ids, required fields, allowed values, evidence for decisions, a `superseded_by` that names another decision of the file (never the decision itself), and `reviewed` true for memories and decisions | That the text is true or complete | 1 |
| Review file validation | `pack --review FILE` | The `entries` and `findings` objects are well formed; every decision is `include`, `exclude` or null; every decided key exists in the inventory; every entry that needs a decision has one; every exclusion has a reason; no link or unreadable entry is included | That the decisions are right | 1 |
| Seal gate | `pack` | No secret or archive finding is left without an accepted reason (`sealing is blocked by N finding(s)`) | Absence of secrets (pattern-based) | 1 |
| Pack self-verification | end of `pack` | Each sealed zip passes `verify` and has the fingerprint just printed; on any failure no zip is left behind | Anything about the source | 1 |
| Structure and hashes | `verify BUNDLE` | Required files present, no foreign entries, manifests and tag manifests list exactly the files, every payload matches both hashes and its name, ledger well formed (required text fields, `root` non-empty, `disposition` a known text, companion record, summary, no control character or lone surrogate in any ledger key or text value: `bundle.json: the text at POINTER holds a control character or is not valid Unicode`) and consistent with the payload, redaction marks of every field item and every item flagged `redacted` equal its redaction rows | Who made it, that its content is safe, that the source was complete | 1 |
| Fingerprint comparison | `verify BUNDLE --fingerprint FP`; required by `plan` and `chat` | The bundle is the one whose fingerprint the user supplied | That the fingerprint itself came by an independent route; correctness of the content | 1 |
| Content gate | `verify BUNDLE --gate` | Secret and archive findings, blocking invisible characters, executable-bearing items and suspicious text, recomputed from the payload and not from the ledger flags | Absence of secrets (pattern-based); note-level invisible characters; secrets and invisible characters in UTF-16 without a byte-order mark; exits 0 even with findings | 1 |
| Gate at integration | `plan`, `chat` | The same scan; findings the user has not accepted stop the command; blocking items are held or withheld | That an accepted finding is harmless | 1 |
| Plan digest | start of `apply`, after the receipt check | Bundle, options and target state equal those when the plan was made; destinations come from the adapter, not from the plan file | Authenticity of the plan file (it can be recomputed); `enable` and `promote` do not compare it, they plan again from the options stored in the receipt | 1 |
| Written-file check | during `apply`, `enable`, `promote` | Each created file has the planned SHA-256 (`did not arrive intact` otherwise) and did not exist before | That the target reads it correctly | 1 |
| Post-apply snapshot | end of `apply` | No guarded setting changed and no runnable file appeared or changed in a guarded folder; otherwise the run is undone. Guarded: every root of the target (file roots included, with the `--root` overrides), the roots of every other adapter at their default or environment-variable locations, and the mapped project folders | Changes outside the guarded paths; changes made by another process that happened to hash the same | 1 |
| Hash check on enable | `enable` | The staged copy still equals the planned hash before it is copied into place | That it was reviewed (the user does that) | 1 |
| Post-enable snapshot | end of `enable` | Only the requested files became active; guarded settings are unchanged | As above | 1 |
| Rollback unchanged-file rule | `rollback` | Only files with their recorded hash are removed; edited files and non-empty folders are kept and listed | That the target is back to its earlier state beyond what the receipt lists. `promote` and `rollback` take no snapshot | 1 |
| Probes | elicited `probe` records; `chat` writes a checks table | The source's answer to a question is recorded with the expected answer | That the target answers the same way; no command asks the question. Probes are quarantined and `promote` refuses them | 1 to store them with `pack`; any tier to ask the question |
| Load check in the target | manual, after `apply` or `enable` | The target's own interface lists the placed skills, agents or instructions | That they behave as on the source. No command performs it | any tier, by the user or the target assistant |
| Companion fingerprint | `verify` of a core bundle, then by eye | The core ledger names a sessions bundle and its fingerprint, printed as `companion sessions bundle of the same migration: fingerprint FP` | That the sessions file at hand is that bundle: no command compares the two values, read both | 1 |

## What the commands print

```text
python -I scripts/migrator.py verify BUNDLE --fingerprint FP --gate
```

- `ignored (not part of the bag): NAME` for each operating-system junk file, before anything else.
- `valid bag: core part of NAME, N items, M payload files`
- `fingerprint: FP  (matches)`, or `(not compared; pass --fingerprint)` when the option is absent
- `created DATE by migrator VERSION from HARNESS`
- `companion sessions bundle of the same migration: fingerprint FP2`, only for a core bundle that has a sessions bundle
- With `--gate`: one `finding ID  ORIGIN  line N  [DETECTOR]` line per finding, one `invisible characters in ITEM: U+XXXX xN` line per blocking item, then `gate: F finding(s), I item(s) with blocking invisible characters, E executable-bearing item(s), S item(s) with suspicious text`. An item above 4 MiB in a text category (memory, elicited records) counts in S with the name `unchecked-large-text`; a Markdown skill, command, agent, rules or output-style file or a TOML agent file above 4 MiB counts in E.

Show the user the fingerprint line, the companion line if there is one, and the gate line. Fingerprint form and comparison rules: `bundle-format.md`.

## Exit statuses and refusals

- 0: success. 1: the command refused or failed; the text after `migrator: ` on standard error is the reason, and every refusal and every operating-system error ends this way. 2: wrong usage (for example a missing `--fingerprint`), or a Python older than 3.9. 3: a fault of the script.
- An unexpected error is not a refusal and prints no traceback. The script prints one line, `migrator: internal error at line N (ErrorType: message); the command stopped. This is a fault of the script, not a refusal`, and ends with status 3. Report the line with the command line; do not treat it as a reason to continue.

| Message starts with | Cause | What to do |
|---|---|---|
| `fingerprint mismatch: the bundle computes to ...` | Wrong or altered file, or a mistyped value; also from `enable` and `promote` when the bundle at the path recorded in the receipt is no longer the applied one | Stop. Fetch the bundle again and take the fingerprint from the source by a second route; for `enable` and `promote` restore the original file at the recorded path |
| `verification failed:` or `the bundle failed verification:` | One of the lines below it | Report the lines; do not read any payload |
| `... does not match its name or the manifests`, `... does not match tagmanifest-sha256.txt` | Damaged or edited content | Ask for a new copy |
| `missing from the bag:`, `unexpected entry in the bag`, `duplicate entry in the bag`, `the archive must hold exactly one top-level folder` | Not a bundle of this format, or repackaged | Ask for the original zip |
| `the archive holds a symbolic link`, `the bag contains a symbolic link or junction`, `encrypted entry`, `more than N entries`, `expands by more than a factor of 200`, `larger than the format allows` | Hostile or malformed archive | Do not open it |
| `the bundle uses format X` | Newer format | Load the matching release of the skill |
| `payload ... is not referenced`, `bundle.json: ...`, `item iNNNNN: ...` | Ledger inconsistent with the bag | Treat as damaged |
| `sealing is blocked by N finding(s)` | `pack`: a secret or archive finding without an accepted reason | Source side: remove the secret, exclude its entry with a reason, or accept the finding with a reason (`security.md`) |
| `the ... bundle failed its own verification, so nothing was kept` | `pack` built a bundle that `verify` rejects | Report the listed reasons; no zip was kept |
| `integration is blocked by N finding(s)` (`plan`) or `the bundle holds N finding(s) that nobody accepted; nothing was written` (`chat`) | Secret or archive finding in the bundle | Show the list. Accept a false positive under `findings` in a review file, with a reason the user gave, or ask for a clean bundle |
| `the review file needs ...`, `cannot read JSON from ...` | A named review or project map file is wrong | Correct the file |
| `--root names a root that the ... adapter does not have`, `--root expects ID=PATH` | Wrong `--root` value | Use a root id that `adapters` lists for the target |
| `adapter file NAME does not follow adapter schema 1: ...` | A `--adapters` folder holds a malformed file | Correct the file named (`adapter-schema.md`) |
| `... is not a plan file written by the plan command`, `... is not a migrator receipt` | Wrong file given | Pass the plan or receipt that the commands wrote |
| `this bundle was already applied here (...)` | A receipt exists in the staging folder | Continue from that receipt, or run `rollback --purge-staging`, then `plan` and `apply` |
| `this bundle was applied here and then rolled back (...)` | The receipt is marked rolled back | Run `rollback --purge-staging`, then `plan` and `apply` |
| `the plan no longer matches the bundle, the options or the state of the target` | The target changed after `plan`, the content of the project map or the adapter folder changed, or the `inputs` or `digest` of the plan file were edited | Run `plan` again and show it. A bundle that was edited gives `fingerprint mismatch` instead, and a moved bundle, review file or project map gives `cannot open ...` or `cannot read JSON` |
| `post-apply check failed:` | A guarded setting or runnable file changed during the run; its files were undone | Report; find what else wrote to the harness folder; run `plan` again |
| `post-enable check failed:` | Same, during `enable` | Same |
| `... changed in staging since it was applied` | A staged file was edited | Do not enable it. Run `rollback --purge-staging` (it removes the staged copies), then `plan` and `apply` again |
| `refusing to overwrite ...` | An output or destination exists, or appeared after the plan was made | Choose a new name; never delete on the user's behalf |
| `refusing to write the bundle to ...`, `refusing to stage files under ...` | Git work tree or sync folder | Choose a local folder, or pass the override with the user's consent |
| `this import was rolled back on ...` | `enable` or `promote` on a receipt that `rollback` marked | Run `rollback --purge-staging`, then `plan` and `apply` again, or stop |

## Limits of all checks

- Completeness of provider-held memory cannot be proven. Elicited items are written down by a model and shown to the user once.
- Verification covers the bundle and its placement. It does not test that a converted agent, hook or MCP entry works in the target.
- A staged configuration snippet is inert until the user registers it; the script does not check the registration.

End of file: migrator 1.0.0, references/verification.md, 81 lines.
