# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `bitrise-step-paymos`, please report it privately to **security@paymos.io**.

Please include:

- A clear description of the vulnerability and potential impact.
- Minimal reproduction steps or a failing test case.
- The Step version (`1.0.0`) and Bitrise stack / Go version.

Please do not open public GitHub issues for undisclosed security vulnerabilities.

## Security Design Controls

This Bitrise Step is engineered for shared CI/CD runners and untrusted build logs:

1. **Zero external dependencies**: Uses only the Go 1.22+ standard library (`go.mod` contains zero third-party `require` statements), eliminating transitive supply-chain risk.
2. **Strict Sandbox-only guard**: `sandbox-smoke` strictly requires Sandbox Payment credentials (`pk_test_*` paired with `sk_test_*`). Production keys (`pk_live_*`, `sk_live_*`), Payout keys (`rk_*`), `rs_*`, and `whsec_*` are rejected before any network call is attempted, and every Sandbox API response must report `is_test: true`.
3. **Canonical origin, TLS 1.2+, no redirects, and anti-SSRF**: Production configuration restricts `api_base_url` strictly to `https://api.paymos.io`, disables ambient HTTP proxies, enforces TLS 1.2+ with system certificate verification, blocks all HTTP 3xx redirects (preventing signed `Authorization: HMAC-SHA256 ...` forwarding), validates resolved IPs at dial time against private/loopback/link-local/metadata/CGNAT/NAT64/tunneled ranges, and caps HTTP responses at 1 MiB.
4. **Offline fail-closed webhook verification**: `verify-webhook` verifies exact raw payload bytes with constant-time comparison across all `(secret, v1)` pairs without short-circuiting, enforces replay tolerance, blocks NUL bytes, `..` path traversal, symlinks, non-regular files, and >1 MiB files, and guards JSON parsing against deep nesting, duplicate keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), UTF-8 BOM, and trailing tokens.
5. **Safe `envman` export**: Exports Step outputs via `envman add --key <KEY> --no-expand` with values piped strictly over stdin so values never appear in process `argv` (`ps`).
6. **Comprehensive log redaction**: All stdout, stderr, and error messages pass through `Redactor`, scrubbing `pk_*`, `sk_*`, `rk_*`, `rs_*`, `whsec_*`, `HMAC-SHA256`, `Bearer`, `Basic`, `X-Webhook-Signature` / `v1=` hex digests, and registered input secrets (including URL-encoded, Base64, `\u00XX`, `\/`, and `%XX` variants) as well as ANSI escape sequences and control characters.
