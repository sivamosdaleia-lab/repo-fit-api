# Security policy

RepoFit 0.1.0 is a local experimental evidence and triage tool, not a security
certification product. Never execute an inspected repository because RepoFit
returned PASS. Keep macOS security controls active.

The HTTP server binds to 127.0.0.1 only. Do not expose it directly to the
Internet. No arbitrary URL fetches, external redirect following, user-supplied
HTTP scanner paths, code execution or dependency installation are supported.

Report vulnerabilities without posting secrets or exploit payloads in public
issues. If the repository owner enables GitHub private vulnerability reporting,
use that channel instead.
