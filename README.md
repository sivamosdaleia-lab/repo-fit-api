# RepoFit API

> Choose repositories by evidence, not stars.

RepoFit is a small, read-only API for assessing **public GitHub repositories**
against explicit requirements. It returns PASS, FAIL or UNKNOWN for every
criterion and links evidence to the repository or a pinned commit. It never
authorizes or executes a target repository's code.

Version: **0.1.0** — experimental documentary and static-screening MVP.
MIT-licensed. Python 3.10+ standard library; no mandatory package,
AI API, cloud deployment, or API key. GitHub connectivity is required for
live evaluation.

## Quick start

```bash
python3 -m unittest discover -s tests -v
python3 -m repofit evaluate honojs/hono
python3 -m repofit serve
```

Open another terminal while the server is running:

```bash
curl -fsS http://127.0.0.1:8765/health
curl -fsS 'http://127.0.0.1:8765/v1/criteria'
curl -fsS 'http://127.0.0.1:8765/v1/evaluate?repo=honojs/hono'
```

OpenAPI 3.1: `http://127.0.0.1:8765/openapi.json`.

| Endpoint | Purpose |
| --- | --- |
| GET /health | Local service status |
| GET /v1/criteria | Supported criteria and mandatory security gate |
| GET /v1/evaluate?repo=owner/repo | All checks on the default-branch snapshot |
| GET /v1/evaluate?repo=owner/repo&criteria=open_source,active_maintenance | Subset; security always included |
| GET /openapi.json | Machine-readable minimal API contract |

The server listens on loopback only. To change port: `python3 -m repofit serve --port 8766`.

Optional: set `GITHUB_TOKEN` locally for higher API limits using a restricted
token; never commit it. The public-appearance check refuses private targets.
The service sends tokens only to the fixed GitHub HTTPS API host and never
follows redirects. GitHub rate-limit errors and network errors are explicit;
there is no retry loop. Server cache: 15-minute TTL, 64 keys, no disk storage.
Uncached HTTP evaluation budget: 2/hour without a token, 20/hour with one.
GitHub has additional rate limits; other traffic may consume the upstream
budget. See https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api.

## Criteria

| Name | What the MVP checks |
| --- | --- |
| open_source | Recognized GitHub SPDX metadata, not dependency licenses or legal advice |
| active_maintenance | Not archived/disabled; last push ≤180 days (activity proxy) |
| local_execution | Explicit self-hosting/local documentary claim |
| macos_arm64 | Explicit Apple Silicon or ARM64 documentary claim |
| no_mandatory_api_keys | Explicit key-free documentation vs required-key signals |
| no_mandatory_cloud | Explicit offline documentation vs mandatory-cloud signals |
| zero_additional_cost | Explicit paid prerequisite blocks; otherwise UNKNOWN until workload and terms are evidenced |
| security_screening | Mandatory bounded static screening + Cisco skill driver when applicable |

A README claim is not actual compatibility, measured performance, or verified
operation. A PASS for a documentary criterion means only that explicit evidence
was found. Conflicting or absent evidence is UNKNOWN. A FAIL blocks
eligibility; an UNKNOWN requires further evidence. Even if all selected
criteria PASS the decision is only ELIGIBLE_FOR_DOCUMENTARY_REVIEW,
never permission to install or run the target.

The GitHub tree is pinned to a commit and each inspected blob SHA is checked.
Limits: 24 UTF-8 files, 64 KiB/file, 512 KiB total, 27 upstream GETs and
25-second request budget (individual timeouts apply). Symlinks, submodules,
binary/unsupported files, path collisions, incomplete trees and truncated
coverage keep the security criterion UNKNOWN. Repository metadata is live
metadata, separate from the pinned file evidence.

## Security driver: Cisco AI Defense Skill Scanner

The required gate uses basic static signals (remote pipe-to-shell, instructions
to disable system protections, dynamic decoding/execution) for human review.
These are **heuristics**, not proof of malware. A legitimate install command
may trigger review.

For repositories containing SKILL.md, RepoFit additionally integrates
[Cisco AI Defense Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner)
through a local CLI adapter. Supply the absolute executable path after
independently reviewing and installing a trusted version:

```bash
python3 -m repofit evaluate owner/skill-repo --scanner /absolute/path/to/skill-scanner
```

Or configure it at service startup:

```bash
python3 -m repofit serve --scanner /absolute/path/to/skill-scanner
```

The driver runs the documented static `scan <dir> --format json` command
on a temporary, integrity-checked, bounded snapshot only, without inheriting
GitHub tokens, credentials or provider API keys. It does not activate LLM,
VirusTotal uploads, Cisco cloud or other optional external analyzers.
No installation is automatic; the caller must trust the scanner executable
itself and independently enforce OS isolation/network restrictions if needed.
The driver never makes an executable path configurable through HTTP.

- HIGH/CRITICAL → FAIL (block, not a confirmed-malware verdict).
- Other findings → UNKNOWN pending human review.
- Missing scanner, incomplete snapshot, errors, or invalid results → UNKNOWN.
- No SKILL.md in a complete snapshot → driver NOT_APPLICABLE.
- No detections in a completed scoped scan → PASS for static screening only,
  never a certificate that the repo is malware-free.

Cisco is specialized for AI skills; its coverage does not extend to arbitrary
binaries, compromised dependencies, future commits, advanced malware, or
runtime behavior. The scanner itself is a third-party tool. The v0.1.0 adapter was validated
on macOS ARM64 with the actual Cisco scanner 2.3.4 (see Validation below).
Do not use it as an antivirus replacement or an unattended execution gate.

## Data handling and evidence

No repo code, hooks, installers, dependency managers or workflows are executed.
Source code is not echoed in reports (only evidence categories, paths, line
numbers and links); discarded snapshots are not written to disk unless a
trusted scanner is explicitly invoked. The scanner snapshot is temporary.
No public hosted API is included in this release. Use locally; deploying a
public service requires authentication, quotas, sandboxing, monitoring and
a security review. GitHub and the external scanner have their own terms.

## Development

```bash
python3 -m unittest discover -s tests -v
```

Tests cover mock GitHub snapshots, integrity, URL restrictions, coverage,
documentary criteria, cost uncertainty, security gate/driver fixtures,
local HTTP routes, caching and budget. Live GitHub and Cisco integration are
not claimed validated by the offline suite.

## Validation

Maintainer-reported checks on macOS ARM64, Python 3.12.16 (2026-12-24):

- 20/20 automated tests passed.
- Live GitHub + local HTTP evaluation: pinned commit `68e751caee45762643d8a96c669d18b0a1567148`, nine of nine files inspected, no target code executed.
- Actual [Cisco AI Defense Skill Scanner 2.3.4](https://pypi.org/project/cisco-ai-skill-scanner/2.3.4/) installed in an isolated virtual environment from 104 binary wheels whose SHA-256 digests matched PyPI; dependency consistency check passed. The main ARM64 wheel was pinned to SHA-256 `ee61f7ab5971bea7d37e37d9321bfcb2439b519bbd702fe119f98083e5a1b77f`.
- Benign synthetic skill: SAFE, no findings, adapter `CLEAR`.
- Adversarial synthetic skill: CRITICAL, one finding, adapter `BLOCK`.

These two controlled examples validate the real CLI integration and one detection case,
not general detection accuracy. Hash verification establishes artifact integrity, not
absence of vulnerabilities. No optional cloud analyzers or API keys were enabled by
RepoFit during the tests. The HTTP API is still local-only, not a hosted service.

## License

MIT for RepoFit source code. Third-party repositories, source data, and tools
remain subject to their own licenses and terms.
