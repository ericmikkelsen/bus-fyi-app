# Story: bus-fyi-app Workers auth kickoff

## Motivation

Bootstrap the `bus.fyi/api/*` Cloudflare Workers app with the minimum secure auth
foundation needed before account, payments, and realtime features can rely on
user identity and subscription state.

## Acceptance Criteria

- [ ] `wrangler.toml` and `schema.sql` define the D1 and KV bindings plus the
      `users` and `sessions` tables required for Workers auth.
- [ ] `src/lib/password.mjs`, `src/lib/tokens.mjs`, and `src/lib/cookies.mjs`
      implement PBKDF2 password hashing, HMAC-signed access tokens, refresh
      tokens stored as SHA-256 hashes, and strict secure cookies using Workers
      runtime APIs.
- [ ] Registration and login endpoints create users and sessions with
      parameterized D1 queries and enforce the 5 requests/minute/IP KV-backed
      rate limit.
- [ ] Refresh rotates tokens on every use, detects replay of revoked refresh
      tokens, and revokes all user sessions when replay is detected.
- [ ] Authenticated users can list active sessions and log out everywhere
      without affecting unrelated platform concerns.

## Chapters

| #   | Branch                                                | Scope (one sentence)                                                                            |
| --- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| 01  | `chapter/bus-fyi-auth-kickoff/01-bindings-and-schema` | Add `wrangler.toml`, D1/KV bindings, and `schema.sql` for Workers auth persistence primitives.  |
| 02  | `chapter/bus-fyi-auth-kickoff/02-auth-libraries`      | Add the password, token, and cookie helpers using Workers-native crypto and cookie settings.    |
| 03  | `chapter/bus-fyi-auth-kickoff/03-registration`        | Implement the registration endpoint that creates users and their first session safely.          |
| 04  | `chapter/bus-fyi-auth-kickoff/04-login`               | Implement the login endpoint with password verification, rate limiting, and session issuance.   |
| 05  | `chapter/bus-fyi-auth-kickoff/05-refresh-rotation`    | Implement refresh-token rotation, replay detection, and user-wide revocation on replay.         |
| 06  | `chapter/bus-fyi-auth-kickoff/06-session-management`  | Implement session listing and logout-everywhere endpoints on top of the existing session model. |

## Out of Scope

- Stripe checkout, customer sync, and webhook handling
- Realtime route wiring and agency adapter implementations
- Frontend/UI work
- Non-auth account-management features beyond session visibility and revocation

## Dependencies

- Cloudflare Workers project with D1 and KV resources provisioned for the target
  environment
- Auth secrets configured with `wrangler secret`, including the HMAC signing key
- Execution mode: sequential, because each chapter builds on the previous auth
  foundation
