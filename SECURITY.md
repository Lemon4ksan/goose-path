# Security policy

## Supported versions

`goose-path` is in alpha (`0.x`). Security fixes are applied to the `main` branch
and the latest tagged release in `version.txt`.

## Reporting a vulnerability

Do not open public GitHub issues or pull requests for suspected vulnerabilities.
Report security bugs through [GitHub Private Vulnerability
Reporting](https://github.com/Lemon4ksan/goose-path/security/advisories/new).

Include the following details in your report:

- Affected source file path (for example, `core/rules.goose` or
  `core/normalize.goose`).
- A reproduction test case written in Goose showing the untrusted path input and
  returned result.
- The impact class: path traversal bypass, symlink root escape, Windows reserved
  device or NTFS ADS bypass, trailing dot/space bypass, or UTF-8 boundary split.

Reports receive an initial triage response within 7 days. Once a fix is verified
on `main`, an advisory is published upon release.

## Scope

The security boundary covers untrusted path strings, archive entry names,
manifest asset paths, symlink targets, and download filenames processed by
`goose_path` APIs.

## Out of scope

- Host filesystem race conditions (TOCTOU) outside the pure Sans-IO validation
  layer.
- Capacity rejection (`Error.PathTooLong`, `Error.NestingTooDeep`, or
  `Error.BufferTooSmall`) when fixed limits are enforced cleanly.
