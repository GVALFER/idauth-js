# idauth interoperability

The @gauts libraries share the following wire and persistence contract. Application services sharing a session must agree on secret, cookie scope, lifetime, client validation, cache TTL, public account fields and access checks.

## Passwords

Use UTF-8 bytes. Select one algorithm for creation and verification. Never infer it from an existing hash. Reject empty input, enforce byte limits before hashing and do equivalent password work when an account or compatible hash is missing.

- Argon2id defaults to PHC v19, 65536 KiB, 3 passes, 4 lanes, 16 random salt bytes, 32 output bytes and a 1024-byte input limit. Encode salt and hash in standard base64 without padding.
- bcrypt requires explicit selection. Default cost is 12, limit is 72 bytes. Only an explicit legacy verification limit may allow longer inputs for existing hashes.

## Database sessions

Use the tables and UTC timestamps in [the SQL example](https://github.com/GVALFER/idauth-go/blob/main/mysql/schema.sql). Store only a lowercase hex SHA-256 digest of the 43-character opaque token (32 random bytes, unpadded base64url). Hash the encoded token string. Do not copy the account payload into the session row. Read the current user, account and access decision together with the session. Reject expired, revoked or disallowed sessions. Revoke on access denial or a mismatch in a required client field. Propagate storage failures.

Validate the complete User-Agent by default. IP and platform are opt-in. Normalize mapped IPv4 and IPv6 loopback to IPv4, reject scoped addresses, remove surrounding platform quotes and trim the platform. Missing required fields never match.

Expiry is the earlier of seven days from the last renewal or 30 days from creation by default. Renewal becomes due after one day from the last update or creation. Keep the token unchanged. Update only an unrevoked row with the observed nullable updated_at. Revalidate after a lost concurrent update. At the exact expiry boundary, reject the session.

## HTTP cookies

Use HttpOnly, Secure, SameSite=Lax and Path=/ by default. Delete cookies with the same scope. Only the opaque cookie (default __ses) supplies the token.

The context cookie (__ctx) is body.signature. Both components use unpadded base64url. The body encodes UTF-8 JSON. Sign the original encoded body using HMAC-SHA-256 with a shared server secret of at least 32 bytes. The message consists of the ASCII label `auth/session-context`, a zero byte, the encoded token, another zero byte and the encoded body. Verify before trusting the payload. JSON key order is irrelevant as long as verification uses the received bytes.

- exp and renew are Unix seconds. The cache field is null by default. If enabled it contains exp and data. Data contains account (id, email, user.id, user.name) and session (id, created in seconds, client with agent, ip and platform as strings or null).
- Missing, invalid, expired or due context triggers database validation and cookie renewal. An unsigned schedule is only a hint to the Next.js adapter. Explicit POST renewal returns both Set-Cookie headers on success.
- Only GET and HEAD may use an unexpired, matching cache before renewal. Revocation and account changes can take up to the cache TTL to affect these reads. Unsafe methods, direct calls, logout and renewal consult storage.

## Social sign-in

Use authorization code with S256 PKCE. The __soc cookie uses the same envelope, signing `auth/social`, a zero byte and the encoded body. Expiry is in Unix **milliseconds**, ten minutes after issuance. Both kinds carry returnTo, errorTo and optional registerTo (null if absent). Only local paths are accepted.

- oauth carries intent (login or register), provider, state and verifier. State and verifier each use 32 independent random bytes, unpadded base64url. Validate state, provider, kind and expiry before exchanging a code.
- registration carries a verified identity with provider, providerId, email, name, username and avatarUrl. Persist only the provider association. Require a matching verified email even on an existing link. Enable registration explicitly.

## Conformance

Check out `idauth-js` and `idauth-go` side by side. With Node.js 22+ on PATH, run `npm ci` and `npm run build` in `idauth-js`, then `go test -tags=interop -count=1 ./...` from `idauth-go`. The bridge exchanges synthetic data over standard input and output. It does not need live provider credentials.
