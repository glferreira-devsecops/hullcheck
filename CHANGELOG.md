# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-21

### Added

- `hullcheck --skills`: a dedicated agent-skill security checker, also included in
  normal repo scans. It discovers `SKILL.md` packages and host command/agent
  manifests, reads the real YAML frontmatter and audits bundled scripts, dependency
  manifests and MCP configs.
- Thirty-four skill rules, including hidden Unicode (zero-width, bidi/Trojan Source,
  tag characters, variation-selector runs, mixed-script homoglyphs), prompt injection
  (overrides, refusal suppression, system-prompt leakage, memory poisoning, scanner
  evasion, unsafe output handling), hidden HTML/CSS and multi-line HTML comments,
  tool poisoning, remote instructions, pipe-to-shell, reverse shells, destructive
  commands, privilege/persistence escalation, load-time `!` commands, frontmatter
  hooks, secret access, exfiltration endpoints and beacons, obfuscation, whitespace
  inflation, insecure TLS, script risks, broken/escaping references, supply chain
  (unpinned, install hooks, registry redirection, typosquat and separator-confusion
  names), non-text artifacts (`.pyc`, symlinks, binaries, oversized files, archives
  with embedded scripts/macros, encrypted archives, zip bombs), lethal-trifecta
  capability analysis across files, and description/behavior mismatch.
- ZIP/DOCX central-directory inspection without extraction or dependencies.
- Negation-aware prose matching so boundaries such as "Do not read `.env` files" are
  not reported as secret access.
- `--sarif` output (SARIF 2.1.0) with stable rule ids, relative URIs, regions and
  `partialFingerprints.primaryLocationLineHash` for GitHub code scanning.
- `review_skills()` library API for scanning only skill rules.
- New fixtures and tests for vulnerable skills, clean skills and the shipped skills.
- Shipped skills now declare `license: MIT` and pass `hullcheck --skills`.

### Changed

- Walker no longer skips `__pycache__` so compiled bytecode inside a skill can be
  reported; binary files are still never quoted.
- `Repo` tracks skipped symlinks, binaries, oversized files and unreadable entries.


## [0.1.1] - 2026-10-25

### Added

- Two privacy checks (LGPD / GDPR): `pii-sensitive-data` flags a migration column
  holding sensitive personal data (CPF, national id, date of birth, health,
  biometrics) with the compliance bar it raises; `tracking-consent` flags
  third-party analytics or marketing tracking loaded without a consent gate.
- Twenty rules in total.

## [0.1.0] - 2026-10-25

### Added

- First release: a read-only, zero-dependency, zero-network repository scanner.
- Eighteen rules, grouped by area:
  - data access: `supabase-rls`, `firebase-rules`, `credential-columns`, `prisma-raw-unsafe`
  - secrets: `client-secret` (incl. GitHub/GitLab/Slack/OpenAI/Anthropic/Google/DigitalOcean tokens), `committed-env`
  - money: `stripe-webhook`
  - transport & auth: `tls-verification-off`, `jwt-alg-none`, `cors-wildcard`
  - frontend: `dangerous-html`, `public-sourcemaps`
  - server config: `debug-enabled`
  - CI & supply chain: `gha-pin`, `gha-pr-target`, `gha-injection`
  - agents & tooling: `mcp-hooks`, `agent-doctor`
- Four reporting lanes: Fix Now, Monitor, Validate Manually, Unverified. Every
  finding carries `file:line` and the quoted source line; `.env` values are redacted.
- `--json` output, `--exit-zero`, and an exit code of `1` on any Fix Now finding.
- `.hullcheckignore` (gitignore-style) and inline `hullcheck:ignore` /
  `hullcheck:ignore-next-line` directives.
- Parallel scan across cores, with deterministic output.
- Shell completions (bash, zsh, fish) and a man page.
- Two portable review skills and a Claude plugin marketplace manifest.
- Prebuilt-binary release pipeline and a self-verifying installer.
- Detection patterns informed by the Gitleaks, Semgrep and zizmor rulesets,
  reimplemented natively to stay dependency-free.

[Unreleased]: https://github.com/glferreira-devsecops/hullcheck/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/glferreira-devsecops/hullcheck/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/glferreira-devsecops/hullcheck/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/glferreira-devsecops/hullcheck/releases/tag/v0.1.0
