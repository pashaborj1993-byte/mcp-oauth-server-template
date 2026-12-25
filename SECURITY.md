# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab) rather than a public issue.

## Threat model in brief

| Threat | Mitigation |
|---|---|
| Token sent to the wrong server / confused deputy | Tokens are audience-bound to the canonical MCP URI (RFC 8707) and rejected otherwise |
| Authorization code interception | PKCE S256 required, codes single-use (replay revokes issued tokens), 60 s lifetime |
| Mix-up attacks | `iss` returned on every authorization response (RFC 9207); issuer must match exactly during discovery |
| Refresh token theft | Rotation on each use, reuse outside a short grace window revokes the whole session |
| Open redirect | Redirect URIs must match exactly (loopback port excepted per RFC 8252); errors before validation never redirect |
| Malicious client metadata URL (SSRF) | HTTPS only, DNS resolved and private ranges refused, no redirects, 5 s timeout, 32 KiB cap, optional host allowlist |
| Credential brute force | scrypt hashing, per-username failure budget, per-IP limits, constant-time comparisons, dummy hash for unknown users |
| DNS rebinding / CSRF from browsers | Host header allowlist and Origin validation on the MCP endpoint |
| Clickjacking of the consent page | `frame-ancestors 'none'`, `X-Frame-Options: DENY` |
| Secret leakage via logs | Tokens only appear as SHA-256 fingerprints; tool arguments are hashed; logger redacts credential fields |
| Audit log tampering | Hash chain over every record, optionally HMAC-keyed; `npm run audit:verify`. Lines cut off the end are not detected: ship the log elsewhere |
| Resource exhaustion | Body size limit, rate limits, bounded in-memory stores with expiry sweeps |

## Operational checklist

- Serve only over HTTPS and set `PUBLIC_URL` accordingly.
- Keep `AS_SIGNING_KEY` and `AUDIT_HMAC_KEY` in a secret manager, not in the image.
- Set `TRUST_PROXY_HOPS` correctly; a wrong value lets clients spoof their IP for rate limiting.
- Ship the audit log to write-once storage and run `npm run audit:verify` regularly.
- Use a shared `AuthStore` and rate limiter before running more than one replica.
