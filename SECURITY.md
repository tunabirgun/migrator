# Security

## Reporting a vulnerability

Report a vulnerability through GitHub's private reporting form: open the repository's Security tab and choose "Report a vulnerability". Do not open a public issue for a vulnerability.

Reproduce the problem with synthetic data. A real migration bundle holds personal data and must not be attached to a report.

## Scope

These count as vulnerabilities in the script:

- A write by `apply`, `enable`, `promote` or `rollback` outside the target adapter's folders, the mapped project folders and the staging folder, or the overwrite of an existing file other than `receipt.json`.
- A network connection, or an upload of any content.
- A change to a permission, hook, MCP or environment setting of any harness made by the script.
- Content that can run code becoming active in a harness folder without the `enable` command.
- A bundle for which `plan` or `chat` proceeds although it holds a finding that was not accepted on the target, or a bundle whose blocking invisible characters or executable-bearing items `verify --gate` and `plan` fail to report.
- A path in a bundle, a link, or an archive that makes the target write outside its destination or exhaust resources despite the path and archive limits.
- A fault in reading an archive, a ledger or an adapter file that leads to any of the above.

These are documented limits, not vulnerabilities; reports that improve them are welcome as ordinary issues:

- A bundle is not encrypted.
- Manifests and the fingerprint prove integrity, not authorship.
- Secret detection is pattern-based and can miss a secret, including one in UTF-16 text without a byte-order mark.
- Invisible characters outside the listed ranges and in binary files are not detected.
- Payloads over 4 MiB are not inspected for frontmatter, inline shell, TOML keys or suspicious text.
- Instruction, skill, rules and command text is copied as it is and loaded by the target as instructions.
- The fingerprint has 80 bits and carries no signature; the adapter folder is trusted.
- Text written by a model about its own memory is unverified until the user reviews it.

The controls and their limits are described in `skills/migrator/references/security.md`.

## Supported versions

Fixes are made on the latest release.
