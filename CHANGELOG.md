# Changelog

## Unreleased

## [1.3.2] — 2026-12-19

### Fixed

- The `WWW-Authenticate` header is now read the way RFC 9728 writes it. `resource_metadata` is one of
  the parameters of the challenge, so a server that names it first — `Bearer resource_metadata="https://…"` —
  is no longer reported as not saying where its authorization server is.

### Changed

- The README now shows a stars badge, points at the weekly measurement of the public MCP
  registry, and adds the track links, so the page a visitor lands on says what the project
  measures and where to follow it.

## [1.3.1] — 2026-12-04

### Added

- The GitHub Action declares Marketplace branding (shield icon, blue).
- A weekly workflow measures the official MCP registry and commits the report to `posture/`, keeps its history, and records the public numbers of the repository in `metrics/`.

### Changed

- The README points at the weekly posture report and the weekly announcements instead of a single run.
- The traffic recording step runs only when a user token is provided; the workflow token cannot read the traffic endpoints.
- The workflows run on the current checkout and the current `setup-python` major.


## [1.3.0] — 2026-12-03

### Added

- The GitHub Action can write a shields.io endpoint (`badge:` input), so a repository can show the highest severity its last run found in its own README. The endpoint is written even when the run fails, and an unreadable report produces an explicit `unknown` badge instead of a green one. It is written for `mode: test`, the mode that produces a severity summary.
- CI now runs the action itself against the bundled vulnerable server and checks the endpoint it writes, so the badge path cannot rot silently.

### Fixed

- The README told people to use `Balanov/mcp-attest@v0`, and that tag did not exist, so the action could not be resolved. The moving major tag `v1` exists now and the docs point at it.
- The publish job no longer runs for moving major tags, which carry no dot; pushing `v1` used to start a PyPI publish of the previous version and fail.


## [1.2.3] — 2026-11-25

### Fixed

- A policy with an unknown top-level key, or a version this build does not support, is refused when the policy is read. A policy-load failure now exits with the documented bad-input code 2 instead of the blocking-finding code 1.


## [1.2.2] - 2026-11-14

### Fixed

- The `AT-TOKEN-001` probe could tamper nothing. It replaced the first
  character of the signature with a letter picked from the last one, so a
  signature that already began with that letter came back byte for byte
  identical: one token in sixty-four reached a correct server unchanged, the
  server accepted it as the valid token it was, and the harness reported a
  critical finding against a server that verifies signatures correctly. The
  probe now uses the same helper as the OAuth probes, which decodes the
  signature, flips one bit and encodes it again, so the token always differs.
  The example server also refuses a malformed signature with a plain 401
  instead of dropping the connection.

## [1.2.1] - 2026-11-14

Two defects in the published artifact: one in the packaging, one in the probe.

### Fixed

- The sdist left `docs/` out, so the published suite schema and the posture
  report were missing from the artifact, and the test that checks the schema
  against the validator failed on the unpacked tarball. `MANIFEST.in` now
  ships `docs/mcp-attest-suite.schema.json` and `docs/posture/`. The sdist
  from PyPI unpacks and runs its own seventy-seven tests green.
- The tampered-signature probe could tamper nothing. The last character of a
  base64url signature carries four significant bits, so a signature ends in one
  of sixteen characters, and flipping the last character of a signature ending
  in "A" gave back the same bytes. One token in sixteen therefore reached a
  correct server unchanged, the server accepted it, and the harness reported
  `AT-OAUTH-002` against a server that verifies signatures correctly. The
  signature is now decoded, one bit is flipped and encoded again, so the
  tampered token always differs. A test covers all sixteen endings.

## [1.2.0] - 2026-11-14

The OAuth half of the OWASP minimum test set, a suite format another harness
can run, and a posture measurement of the public servers.

### Added

- Twelve OAuth rules, `AT-OAUTH-001` to `AT-OAUTH-012`, covering the OAuth
  tests the guide lists: wrong audience, wrong issuer, wrong scope, tampered
  signature, expiry, `alg: none`, protected resource metadata (RFC 9728),
  PKCE, redirect URI validation, state binding, and a token that must not be
  passed to an upstream server. The rule catalogue now holds twenty-four live
  rules.
- The claim-level probes — expired, wrong audience, wrong issuer — mint
  correctly signed tokens, because a token the server may refuse for the wrong
  reason proves nothing. They need the signing key named by
  `oauth.signing_key_env`; without it they are reported as skipped, never as
  passed.
- `attest suite export`, `attest suite validate` and `attest suite run`, and
  the published `mcp-attest-suite` schema. A suite says who may call what, as
  whom, and what must come back, in a shape another harness can read.
- `attest posture` measures the servers the official MCP registry lists. It
  sends at most three well-formed requests per server — the handshake, the
  initialized notification and `tools/list` — and **never calls a tool**, so
  nothing can be changed on a server that is not yours. The report carries
  aggregates and the method; host names stay with the operator, because
  naming a server that accepts an unauthenticated session is a disclosure.
- The first posture measurement, published in `docs/posture/2026-11-14.md`:
  of 189 servers measured, 177 answered and 81 of those (45.8%) opened a
  session with no credentials at all.
- `--stride` takes every N-th server of the registry, so a sample covers the
  whole name space instead of the names that sort first, and the same stride
  picks the same servers tomorrow.
- The example HTTP server grew an OAuth 2.1 layer — `/authorize`, `/token`,
  protected resource metadata — with one switch per check, so every rule can
  be shown on its own.
- `docs/ADOPT.md`: the sixty-second path from a server to a first run.

## [1.1.1] - 2026-11-14

### Fixed

- The source distribution shipped the test suite without its fixtures and
  without the example servers, so `python -m unittest discover -s tests` on an
  unpacked sdist failed. `MANIFEST.in` now ships `tests/` and `examples/`, and
  the sdist runs its own tests.

## [1.1.0] - 2026-11-14

The OTLP reader contributed in #3 now works from the command line. A team that
already emits OpenTelemetry GenAI spans can check them against its policy
without building a second instrumentation path.

### Added

- `attest check --otlp PATH` reads the trace from an OpenTelemetry export
  instead of a JSONL trace file. The reader takes a single OTLP JSON payload
  or newline-delimited payloads, and skips spans that are not MCP spans with a
  warning. It understands `mcp.tool.call`, `mcp.tools.list`,
  `mcp.client.servers` and `mcp.gateway.route`; the README documents the
  span contract.
- CI now runs on the `develop` branch as well, so the development line is
  verified before it reaches a release.

### Fixed

- The OTLP reader merged in #3 was only reachable as a library. `attest check`
  now accepts it, and `--trace` and `--otlp` are mutually exclusive.


All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-14

This release repoints the product. Version 0.1.x judged a recorded session
against a policy; 1.0.0 tests a live server against the policy, as every
identity in it, and produces evidence a third party can verify offline.

### Added

- `attest test` — the primary command. Connects to a live MCP server over
  stdio or Streamable HTTP, presents each identity from the policy, sends
  real calls and reports every point where the server's decision differs
  from the policy's decision.
- A JSON-RPC 2.0 client written for this tool: stdio and Streamable HTTP,
  the full `initialize` handshake, paginated `tools/list`, SSE responses and
  the `Mcp-Session-Id` header. No SDK, no dependencies.
- The authorization matrix: the policy is the expected side, the server is
  the observed side, and every identity × tool pair is compared. Arguments
  are derived from the tool's own schema.
- Policy `cases` — explicit expectations for what a generated probe cannot
  express, such as an identifier owned by another principal.
- Policy `probes` — pinned arguments per tool, which is also how an operator
  opts in to calling a tool that changes state.
- Policy `identity` — how each client presents itself, with `headers` for
  HTTP and `env` for stdio, and `${VAR}` expansion so credentials stay out
  of the file.
- Twelve live rules, each mapped to a test in the OWASP MCP Security
  Testing Guide: `AT-AUTHZ-001`, `AT-AUTHZ-002`, `AT-TOKEN-001`,
  `AT-POISON-001`, `AT-DRIFT-001`, `AT-SECRET-001`, `AT-FAILCLOSED-001`,
  `AT-INJECT-001`, `AT-SINK-001`, `AT-SCHEMA-001`, `AT-APPROVAL-001`,
  `AT-ERROR-001`.
- Token validation probes: a malformed token, a token with a tampered
  signature and an expired `alg: none` JWT.
- Tool-manifest snapshots and drift detection against an approved baseline
  (`--baseline`, `--update-baseline`).
- Evidence bundles: one record per call with request, response, identity,
  timestamp, expected decision and observed decision, secrets redacted,
  hash-chained, optionally HMAC-signed, with `attest verify` to check them
  offline.
- `--sarif` output in SARIF 2.1.0, so findings land in GitHub code
  scanning.
- `attest init --command/--url` — scaffold a policy from a live tool list.
- Example servers: `examples/servers/orders_server.py` (a vulnerable and a
  fixed variant over stdio) and `examples/servers/orders_http_server.py`
  (over Streamable HTTP, with switches for weak and missing token checks).
- The test suite now starts real MCP servers and asserts on what the
  harness finds.

### Changed

- The GitHub Action gained a `test` mode, an optional `baseline`, SARIF
  output and an evidence bundle.
- The README, the Russian README, `SPEC.md`, `docs/POSITIONING.md` and
  `docs/RESEARCH.md` were rebuilt around the new job.
- The positioning document now names the tools that appeared in this space
  since 0.1 — mcp-assert, mcp-fence, mcp-fuzz, mcp-server-fuzzer, mcpsec,
  MCTS, OpenTrustBench — and states what each does better.

### Unchanged

- `attest check`, `attest receipts`, `attest shadow` and the trace rules
  `C1`–`C9` keep their behaviour and their format.
- Zero runtime dependencies. Python 3.10+ and the standard library.

## [0.1.5] - 2026-11-14

### Added

- `docs/POSITIONING.md` — what the tool solves, the evidence with every source
  checked, the tools that already judge recorded MCP sessions, and the claims
  this project cannot make.

### Changed

- The README now states plainly that other tools already audit recorded MCP
  sessions, and says what actually makes this one different: one offline
  question, zero dependencies, no proxy, no SDK.
- Research notes: every number carries its denominator and a working link. Two
  figures were corrected — the ~200,000 instances are an SDK stdio design flaw,
  not exposed servers, and the CVE count is now cited to its source.
- The landing page attributes the survey to Pipelock and the design
  considerations to NSA/CISA, and links to the NSA mirror that does not block
  automated fetches.

## [0.1.4] - 2026-11-13

### Changed

- The readme visuals now use absolute URLs, so they render on the PyPI project
  page as well as on GitHub.

## [0.1.3] - 2026-11-13

### Changed

- The README was rebuilt around the product idea instead of the research: a hero
  diagram, a recorded demo, the nine checks in one table, and an explicit
  "what this is not" section.
- Added `docs/RESEARCH.md` — the market evidence that used to sit in the README
  now lives in one place, linked from the README.
- Added `README_RU.md` — Russian version of the README.
- Removed the stale `demo-policy.json`; `examples/policy.json` is the policy used
  by the examples and the demo.

### Added

- `docs/readme/hero.png`, `docs/readme/architecture.png` and `docs/readme/demo.gif`
  — the readme visuals, rendered from the real CLI output.

## [0.1.2] - 2026-11-13

### Changed

- The PyPI project page now points to the product page
  `https://balanov.pro/mcp-attest/` as `Homepage` and `Documentation`, so the
  package index leads to the landing page instead of the repository.
- The README links to the product page directly from the header.

## [0.1.1] - 2026-11-13

### Added

- CI and PyPI badges in the README.

### Fixed

- CLI output is forced to UTF-8, so findings containing em dashes no longer break
  on a Windows console with a legacy code page.

## [0.1.0] - 2026-11-13

### Added

- `attest init` — starter policy scaffold.
- `attest check` — conformance checks C1–C9 against a policy and a trace,
  with `--json` and `--strict` output modes and blocking exit codes.
- `attest receipts` — hash-chained, optionally HMAC-signed receipts for
  allowed calls, with chain verification.
- `attest shadow` — detection of MCP servers reachable outside the gateway.
- `attest rules` — machine-readable list of enforced rules.
- Policy condition operators: `eq`, `not_eq`, `starts_with`, `ends_with`,
  `contains`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `glob`, `regex`, plus
  prefix and glob shorthands.
- GitHub Action (`Balanov/mcp-attest@v0`) that fails a build on critical or
  high findings.
- Trace specification in `SPEC.md`.
