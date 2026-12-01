# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-01

### Added
- `Export-ADNesting.ps1`: single self-contained offline HTML report of AD group nesting.
- Views: Contents, Where it is nested, Map, Privileged, Issues.
- Built-in administrative groups detected by SID; accounts that are admins only through nesting.
- CSV export (effective members, group membership, privileged accounts).
- Single-group mode (`-Group`) using `LDAP_MATCHING_RULE_IN_CHAIN`.
- Interactive start-up (language, domain, scope, output path) or fully parameterized run.
- Italian / English interface, light / dark theme, help popups and guide.
- `tools/New-TestNesting.ps1`: creates/removes a test nesting structure.
