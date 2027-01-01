# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2027-01-01

### Added

- MCP protocol `2025-11-25` negotiation. Clients requesting it previously fell
  back to `2024-11-05`.

### Changed

- Development dependencies updated: `@earendil-works/pi-coding-agent` 1.12.0,
  TypeScript 7.1.2, `tsx` 4.23.18, `typebox` 1.4.13, `@types/node` 26.6.12.
  Specs are now caret ranges instead of floating `latest`/`*` tags, so the
  intended majors are visible in `package.json` and Dependabot bumps ranges.
- CI runs once per pull request (push builds limited to `main`), cancels
  superseded runs, and times jobs out at 10 minutes. The macOS leg runs on
  Node 24 only; queued macOS runners repeatedly cancelled the second macOS
  leg before it started. Node 22 remains covered on Ubuntu and Windows.
- Supersedes 0.3.1, which was committed but never published to npm.

### Fixed

- `set_analysis_options` can now set enum-typed and file-typed analysis
  options (every enum option previously failed with a Ghidra type error), and
  invalid numeric or enum values now name the option and the rejected value.
- Dev-only `minimatch` advisories (via pi-coding-agent) cleared with an npm
  `overrides` pin; `npm audit` reports no vulnerabilities.

## [0.3.1] - 2026-10-20

### Changed

- Republished with no functional changes. The pi.dev catalog row for `pi-ghidra`
  lost its download statistics after the 0.3.0 publish, which also removes the
  package from the catalog listing while its detail page still resolves. A new
  version rewrites the registry document so the catalog can index it again.
  Install, discovery, and the tool surface are identical to 0.3.0.

## [0.3.0] - 2026-10-19

### Added

- omp support: `omp.extensions` manifest, omp agent-directory config resolution,
  and install instructions for `omp plugin install` / `omp plugin link`.
- Shared JSON Schema (`src/schema.ts`) and metadata (`src/metadata.ts`) so the Pi
  extension and MCP server cannot drift.
- Request validation for every entry point: unknown fields, action requirements,
  ranges, batch size, and per-action target rules fail before a JVM starts.
- `PI_GHIDRA_CONFIG` to relocate the settings file.
- MCP protocol tests and validation/truncation unit tests.
- Community files: contributing guide, security policy, code of conduct, changelog,
  issue templates, pull request template, and Dependabot.

### Changed

- MCP server negotiates the client protocol version, advertises server instructions,
  reports its version from `package.json`, and exits only after in-flight calls settle.
- Search actions return `{ matches, scannedBytes, truncated }` instead of a bare array,
  so a truncated scan is visible.
- `exports` now includes the primary symbol type/source and every symbol at the address.
- `health` returns `ghidraHome: null` plus an `error` when Ghidra is missing.
- TypeScript target raised to ES2024 with `noUncheckedIndexedAccess`.
- README rewritten with host-specific quick starts, architecture, and SEO metadata.

### Fixed

- Cache imports are staged in `project.next` and renamed after success; a crash can no
  longer leave a half-written project.
- Manifests are validated before use and written atomically.
- Config saves merge only defined fields instead of writing `undefined` keys.
- A stale reaper directory no longer blocks artifact locks forever.
- Lock and queue waits honor cancellation.
- Cancelling a queued call releases the queue slot.
- `rebuild` and `batch` now require a binary.
- Windows cache-path validation no longer rejects valid POSIX paths.
- Ghidra script failures surface the script's structured error instead of `exit 1`.
- Java: locale-independent case folding, two-digit hex validation, address parsing
  without unchecked exceptions, partial memory reads across holes, deterministic call
  graph ordering, pagination for references and call graphs, bounded batch size, and
  safer numeric parsing.
- UTF-8 truncation no longer splits a multi-byte character.
- Extension no longer imports host-only helpers, so the same module loads under omp.

### Removed

- Unused `StringEnum`, `formatSize`, and host `truncateHead` imports.
- `NPM_PUBLISH_STEPS.tmp.md` (publishing steps moved to the README/CONTRIBUTING flow).

## [0.2.0] - 2026-07-28

### Added

- Guided setup, automatic Ghidra discovery, `/ghidra-setup`, and persistent settings.
- MCP stdio server exposing the same tool as the extension.
- Health, discover, and setup actions.
- Real-Ghidra integration suite.

## [0.1.0] - 2026-07-27

### Added

- Initial release: headless import/analysis, decompilation, listing queries, xrefs,
  call graphs, memory, searches, reanalysis, and cached project edits.
