# MCP OAuth Server Template

A security-focused TypeScript template for a **remote MCP server protected by OAuth 2.1**, built to the [MCP authorization spec 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) on the official [MCP TypeScript SDK v2](https://www.npmjs.com/package/@modelcontextprotocol/server).

Remote MCP connectors fail most often at login: tokens expire mid-session, refreshes race and log users out, and scopes are all-or-nothing. This template handles those cases for you, so you can concentrate on your tools.

| | |
|---|---|
| **OAuth 2.1** | Authorization code + PKCE (S256 only), RFC 9728 Protected Resource Metadata, RFC 8414 AS metadata, RFC 8707 audience binding, RFC 9207 `iss` in responses, RFC 7009 revocation |
| **Client registration** | Client ID Metadata Documents (preferred in 2026-07-28), Dynamic Client Registration (RFC 7591), pre-registered clients |
| **Reliable refresh** | Rotating refresh tokens with sliding expiry, an absolute session cap, a **grace window for lost responses and racing refreshes**, and theft detection that revokes the whole session |
| **Scopes** | Per-tool scope requirements, scope hierarchy (`admin` ⇒ `notes:write` ⇒ `notes:read`), `403 insufficient_scope` challenges for step-up authorization |
| **Rate limiting** | Token buckets per user+client on `/mcp`, per IP on OAuth endpoints and unauthenticated traffic, per username on failed logins. Standard `RateLimit-*` and `Retry-After` headers |
| **Audit log** | Structured events for every auth decision, token lifecycle step and tool call. Append-only JSONL with an (optionally HMAC-keyed) **hash chain**, so an edited line or a gap is detectable (set `AUDIT_HMAC_KEY`, or the chain can be recomputed). No secrets or tool arguments are logged |
| **Hardening** | Host and Origin validation (DNS rebinding), body size limit, strict CSP and anti-framing on the consent page, scrypt password hashing, constant-time comparisons, SSRF guard for metadata fetches, hashed secrets at rest, non-root read-only Docker image |
| **Two modes** | `embedded`: the server is its own authorization server. `external`: validate tokens from Auth0, Keycloak, Entra ID, Okta and others via JWKS |
| **Tested** | 80+ tests, including the **official MCP client SDK** running discovery, login, transparent refresh and step-up against the server |

## Quick start

```bash
npm install
npm run dev            # http://localhost:3000/mcp
```

With no users configured, development mode creates a temporary `dev` user and prints its password in the log. Try it with the MCP Inspector:

```bash
npx @modelcontextprotocol/inspector
# Transport: Streamable HTTP, URL: http://localhost:3000/mcp, then "Connect" and sign in
```

Run the tests:

```bash
npm test
```

## Production setup

1. **Signing key.** Generate one and keep it secret:
   ```bash
   npm run gen:key          # prints AS_SIGNING_KEY and its public half
   ```
2. **Users.** Hash a password per user (reads it from stdin without echo):
   ```bash
   npm run hash:password -- alice
   ```
   Put the output in `AS_USERS` (comma separated). Limit scopes per user with `AS_USER_SCOPES=alice=notes:read notes:write;bob=notes:read`.
3. **Configure.** Copy `.env.example` to `.env` and set `PUBLIC_URL` to your HTTPS URL. The server refuses to start in production without HTTPS, a signing key or users.
4. **Run.**
   ```bash
   docker compose up -d --build
   ```
   Put it behind a TLS-terminating proxy and set `TRUST_PROXY_HOPS` to the number of proxies so client IPs are correct.

### Connect from Claude

In Claude, add a custom connector with the URL `https://your-host/mcp`. Claude finds the authorization server through the 401 challenge, registers itself (Client ID Metadata Document or DCR), and opens your consent page. Nothing has to be pre-registered.

### Using an external identity provider

```env
AUTH_MODE=external
AUTH_ISSUER=https://your-tenant.eu.auth0.com/
AUTH_AUDIENCE=https://mcp.example.com/mcp   # defaults to PUBLIC_URL + MCP_PATH
AUTH_SCOPE_CLAIM=scope                      # Entra ID: scp
```

The server discovers the IdP's JWKS using the order the MCP spec requires (RFC 8414 path insertion, OIDC path insertion, OIDC appending), checks that the `issuer` in the metadata matches exactly, and caches keys with automatic refetch on key rotation. Configure your IdP to put this server's URL in the token audience (Auth0 "API identifier", Keycloak audience mapper, Entra ID "Application ID URI").

## How token refresh stays reliable

Every login starts a token *family*. Each refresh rotates the refresh token (OAuth 2.1 for public clients) and extends the session, up to an absolute limit.

| Situation | What happens |
|---|---|
| Normal refresh | New access token and new refresh token, session extended (`REFRESH_TOKEN_TTL`, sliding) |
| Response lost, client retries with the old refresh token | Inside `REFRESH_REUSE_GRACE` (60 s): a fresh valid pair is issued, the user stays logged in |
| Two requests refresh at the same time | Both get valid tokens (same grace rule; atomic rotation) |
| Old refresh token used after the grace window | Treated as theft: the whole family and its access tokens are revoked, audit event `oauth.refresh_reuse_detected` |
| Authorization code used twice | Second use fails and the tokens from the first use are revoked |
| Session reaches `REFRESH_TOKEN_ABSOLUTE_TTL` | `invalid_grant` with a clear message, the user signs in again |

Access-token expiry is capped at the end of the session, and errors use `invalid_grant` only when the grant is really dead, so clients know when to retry and when to re-authenticate.

## Scopes and step-up

Scopes live in [`src/auth/scopes.ts`](src/auth/scopes.ts). The 401 challenge asks for the base scope (`notes:read`), and `scopes_supported` lists the minimal set, as the spec recommends. Tools that need more declare it:

```ts
server.registerTool('add_note', {
  inputSchema: z.object({ text: z.string() }),
  scopeChallenge: requireScopes(SCOPES.NOTES_WRITE)
}, handler);
```

A token without that scope gets:

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope", scope="notes:write", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

and spec-compliant clients re-authorize with the union of their scopes. Granted scopes are expanded through `IMPLIES` when the token is verified, so `admin` satisfies every check.

## Audit log

Set `AUDIT_LOG_FILE` (and preferably `AUDIT_HMAC_KEY`). Each line is one event:

```json
{"ts":"2026-12-12T17:40:01.123Z","seq":42,"type":"mcp.tool_call","outcome":"success","tool":"add_note","subject":"alice","clientId":"https://client.example.com/oauth/metadata.json","scopes":["notes:read","notes:write"],"argKeys":["text"],"argHash":"9f2c…","durationMs":3,"prev":"5d1e…","hash":"a07b…"}
```

Verify integrity at any time:

```bash
AUDIT_HMAC_KEY=... npm run audit:verify -- /var/log/mcp/audit.jsonl
# OK: 1834 records, hash chain intact.
```

The chain can't show that lines were cut off the end of the file. The record count and the last
`seq` can, if you keep them (or ship the log) somewhere this server can't write.

Event types: `auth.token_rejected`, `auth.insufficient_scope`, `oauth.client_registered`, `oauth.login_failed`, `oauth.authorize_denied`, `oauth.code_issued`, `oauth.token_issued`, `oauth.token_refreshed`, `oauth.refresh_replay_within_grace`, `oauth.refresh_reuse_detected`, `oauth.token_revoked`, `oauth.token_error`, `mcp.tool_call`, `ratelimit.exceeded`, `http.request_rejected`.

## Project layout

```
src/
  index.ts              entry point, graceful shutdown
  app.ts                wiring: middleware, discovery, auth gate, MCP endpoint
  config.ts             validated environment config (fails closed)
  mcp/server.ts         your tools go here (per-request McpServer with caller identity)
  auth/verifier.ts      JWT access-token validation, AS discovery
  auth/scopes.ts        scope list and hierarchy
  as/                   embedded OAuth 2.1 authorization server
    routes.ts           /authorize, /token, /register, /revoke, metadata, JWKS
    tokens.ts           issuing, rotation, grace window, reuse detection
    clients.ts          CIMD, DCR, static clients, redirect URI rules, SSRF guard
    users.ts            user directory (swap for your IdP or database)
  store/authStore.ts    storage interface + in-memory implementation
  security/rateLimit.ts token-bucket limiter
  audit/audit.ts        hash-chained audit log
test/                   unit, HTTP and SDK interop tests
```

## Adapting the template

- **Your tools:** replace the notes tools in `src/mcp/server.ts`. Keep `audited(...)`, `scopeChallenge` and annotations.
- **Your scopes:** edit `SCOPES`, `IMPLIES`, `BASE_SCOPES` and `SCOPES_SUPPORTED` in `src/auth/scopes.ts`, and the labels in `src/as/pages.ts`.
- **Your users:** implement `UserDirectory` (`src/as/users.ts`) against your database, or use `AUTH_MODE=external`.
- **More than one replica:** implement `AuthStore` on Redis or Postgres and the `RateLimiter` interface on Redis. Both interfaces are small and every operation maps to one key or row; `markCodeUsed` and `markRotated` must be atomic (e.g. `SET ... NX` / `UPDATE ... WHERE status='active'`).
- **Key rotation:** generate a new key, move the old public key into `AS_PREVIOUS_PUBLIC_KEYS`, deploy, and remove it after `ACCESS_TOKEN_TTL` has passed.

## Configuration reference

All settings are environment variables; see [`.env.example`](.env.example) and [`src/config.ts`](src/config.ts) for every option and its default. Durations accept `30s`, `15m`, `12h` or `30d`.

## Protocol support

The SDK serves both the 2026-07-28 protocol and 2025-era clients (stateless Streamable HTTP) on the same endpoint, so current and older MCP clients can both connect.

## License

[MIT](LICENSE)
