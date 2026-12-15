# sl-contribution-api

Backend API for the Star Legends contribution platform: admins create
contribution drives (causes with a target amount and deadline), and the
public contributes money toward them online, mainly by mobile money,
without needing an account.

Frontend: [sl-contribution-ui](https://github.com/bliss-armah/sl-contribution-ui)

## Stack

- Node.js + TypeScript (strict, ESM)
- [Fastify](https://fastify.dev) HTTP server
- Postgres (Supabase-managed) with [Drizzle ORM](https://orm.drizzle.team)
- [Zod](https://zod.dev) for environment and request validation
- Paystack Ghana for payments (MTN / Telecel / AT MoMo + cards)
- Arkesel for SMS receipts, Resend for email

The API owns all money logic. The UI never talks to Paystack or the
database directly.

## Run locally

You need Postgres. Either use Docker:

```bash
docker compose up -d   # postgres:16 on localhost:5432, db/user/pass sl_dev
```

or point `DATABASE_URL` at any local Postgres you already run (create a
database first, e.g. `createdb sl_dev`).

```bash
npm install
cp .env.example .env   # defaults match docker-compose; set JWT_SECRET,
                       # ADMIN_EMAIL and ADMIN_PASSWORD to your own values
npm run db:migrate     # apply migrations
npm run seed:admin     # create/update the admin from ADMIN_EMAIL/PASSWORD
npm run dev            # tsx watch, http://localhost:4000
```

`seed:admin` is idempotent: re-running it resets that admin's password.
`JWT_SECRET` is required in production; in development the server falls
back to a public dev secret and logs a loud warning.

Other scripts:

```bash
npm run build       # tsc -> dist/
npm start           # node dist/index.js
npm run typecheck   # tsc --noEmit
npm run db:generate # generate a migration from src/db/schema.ts
npm run db:migrate  # apply migrations (needs DATABASE_URL)
npm run reconcile   # read-only ledger vs Paystack transaction list
npm run sweep:pending # re-verify stale pending contributions + resolve stale processing refunds
npm run sweep:refunds # resolve stale processing refunds only
```

## Endpoints

All errors use one shape: `{ "error": { "code", "message", "details?" } }`.
Amounts are integer pesewas. Campaign responses look like:

```json
{
  "campaign": {
    "id": "uuid", "slug": "help-ama", "title": "...", "story": "...",
    "photoUrl": null, "category": null,
    "targetAmountPesewas": 500000, "raisedAmountPesewas": 0,
    "contributorCount": 0, "deadline": "2027-01-01T00:00:00.000Z",
    "status": "active", "createdAt": "...", "updatedAt": "..."
  }
}
```

`raisedAmountPesewas` and `contributorCount` are aggregated live over
successful contributions, never stored counters.

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| GET | `/health` | - | `{ "status": "ok" }` |
| POST | `/auth/login` | - | `{ email, password }` -> `{ token, admin }`; rate-limited |
| GET | `/auth/me` | Bearer | `{ admin }` |
| POST | `/users/register` | - | `{ email, password (>=8), displayName }` -> 201 `{ token, user }`; username auto-generated; duplicate email 409 `EMAIL_TAKEN`; rate-limited |
| POST | `/users/login` | - | `{ email, password }` -> `{ token, user }`; generic 401, no enumeration; rate-limited |
| GET/PATCH | `/users/me` | User Bearer | `{ user }`; PATCH `{ displayName?, username?, leaderboardOptOut? }`, username `^[a-z0-9_]{3,30}$`, collision 409 `USERNAME_TAKEN` |
| POST | `/users/me/password` | User Bearer | `{ currentPassword, newPassword }` -> `{ success: true, token }`; bumps `token_version`, revoking all older tokens, UI rotates its cookie to the returned token |
| POST/DELETE | `/users/me/avatar` | User Bearer | multipart single file (JPEG/PNG/WebP by magic bytes, max 2 MB, metadata stripped) -> `{ user }`; DELETE clears it |
| GET | `/uploads/avatars/:file` | - | Avatar bytes, `nosniff`, CSP `default-src 'none'; sandbox`, `max-age=86400` cache |
| POST | `/users/me/claim` | User Bearer | `{ reference, phone }` claims a successful unclaimed guest contribution; one generic error for every mismatch; rate-limited, audit-logged |
| GET | `/users/me/contributions` | User Bearer | Own contributions, paginated (`limit`/`offset`, `total`) |
| GET | `/users/me/stats` | User Bearer | `{ totalGivenPesewas, contributionCount, campaignsSupported, memberSince, badges }` (successful, anonymous included) |
| GET | `/leaderboards/global?period=all\|month` | - | Top 50 `{ period, leaderboard: [{ rank, user: { displayName, username, avatarUrl }, totalGivenPesewas, contributionCount }] }` |
| GET | `/campaigns/:slug/leaderboard?period=all\|month` | - | Same per campaign; 404 unless campaign is active |
| GET | `/users/:username` | - | Public profile `{ user: { displayName, username, avatarUrl, memberSince, totalGivenPesewas, badges } }`; opt-out -> total `null`, badges `[]`; 404 unknown/inactive |
| GET | `/campaigns` | - | `{ campaigns: [...] }`, active only, newest first |
| GET | `/campaigns/:slug` | - | `{ campaign }` incl. `recentContributors` (latest 20 successful, anonymous masked, no phone/email); 404 unless active |
| POST | `/campaigns/:slug/contributions` | - | Start a contribution; see below. Rate-limited |
| GET | `/contributions/:reference/status` | - | `{ status, amountPesewas, campaign: { title, slug }, createdAt }`; no personal data |
| POST | `/webhooks/paystack` | Paystack signature | `charge.success`/`charge.failed` (verified server-to-server), `charge.dispute.create`/`.resolve` (recorded, never auto-reversed), `refund.pending`/`.processing`/`.needs-attention` (record provider state), `refund.processed`/`.failed` (finalize/fail only a matched processing refund; anything else audit-flagged); unknown events 200 ignored |
| GET | `/settings` | - | `{ contributionsEnabled, paymentsConfigured }` (kill switch state, whether a Paystack key is set) |
| GET | `/admin/campaigns/:id/contributions` | Bearer | Paginated (`limit`/`offset`, default 50 max 200, `total`); phone/email masked |
| GET | `/admin/contributions/:id/reveal` | Bearer | Full phone/email for one contribution; audit-logged |
| GET | `/admin/campaigns` | Bearer | all statuses, newest first, paginated with `total` |
| GET/PATCH | `/admin/settings` | Bearer | Kill switch `{ contributionsEnabled }`; PATCH audit-logged |
| GET | `/admin/dashboard` | Bearer | Totals: raised (successful intended), counts, pending refunds, kill switch |
| GET | `/admin/audit` | Bearer | Paginated audit entries with actor email |
| POST | `/admin/contributions/:id/refund-requests` | Bearer | Maker: request refund `{ reason }` (successful only) |
| POST | `/admin/refund-requests/:id/approve` | Bearer | Checker (must differ from maker): queues the Paystack refund; row stays `processing` until Paystack confirms |
| POST | `/admin/refund-requests/:id/reject` | Bearer | Reject a pending request `{ reason }` |
| GET | `/admin/refund-requests` | Bearer | Paginated, optional `status` filter, maker/checker emails |
| GET | `/admin/reconciliation` | Bearer | Read-only ledger vs Paystack report; `{ configured: false }` without a secret key |
| POST | `/admin/campaigns` | Bearer | 201 `{ campaign }`; slug auto-generated from title |
| PATCH | `/admin/campaigns/:id` | Bearer | partial update; slug never changes |

Contribute body: `amountPesewas` (intended amount, integer, 100 to
10,000,000), `name`, `phone` (Ghana number), `email`, optional
`anonymous` (default false), optional `message` (max 500). Send an
`Idempotency-Key` header (8-200 chars) per attempt: replaying it returns
the same contribution and checkout URL without a second charge. Response
201: `{ reference, authorizationUrl, amountPesewas, chargedPesewas,
processingPesewas, linkedToAccount }` where charged is the grossed-up
amount and `linkedToAccount` says whether the gift landed in the
contributor's account (valid user token, or linked on replay) or
went in as guest. Replay is bound to amount + email + phone +
anonymous: any difference is 409 `IDEMPOTENCY_KEY_CONFLICT`. A
guest-created contribution replayed by a signed-in user with
identical details is linked to that user (`linkedToAccount: true`);
a contribution already linked to an account only replays to that
same account, a different user or a guest replay gets the generic
409 and never the checkout URL. Redirect the
contributor to `authorizationUrl`; Paystack returns them to
`PUBLIC_UI_URL/contribute/callback`, where the UI polls the status
endpoint. Non-active campaigns 404; an active campaign past its deadline
returns 409 `CAMPAIGN_DEADLINE_PASSED`. With no `PAYSTACK_SECRET_KEY`
configured, contribution creation and the webhook return 503
`payments_not_configured` and create no rows. A payment initiated before
the deadline but confirmed by Paystack after it is still credited (the
money was taken). Receipts go by Arkesel SMS / Resend email only when
their keys are configured; otherwise they are logged as skipped.

Create campaign body: `title` (3-120), `story` (min 20),
`targetAmountPesewas` (positive integer), `deadline` (ISO datetime, must
be in the future), optional `status`
(`draft`|`active`|`paused`|`closed`, default `draft`), `photoUrl`,
`category`. PATCH accepts any subset of the same fields.

## Phase 3: admin tools, refunds, reconciliation

**Kill switch.** `PATCH /admin/settings { "contributionsEnabled": false }`
pauses all new contributions instantly: the contribute endpoint returns
503 `contributions_paused` before creating any rows or calling Paystack.
Default is enabled (no settings row needed). A settings row with a
malformed (non-boolean) value fails **closed** (paused) and is
audit-flagged, never read as open. Toggles are audit-logged.
The public `GET /settings` exposes only this boolean so the UI can hide
the contribute form. In-flight payments already at Paystack still credit
via webhook/sweeper; the switch stops new initiations, it does not strand
money already taken.

**Second admin (required for refunds).** Refunds are maker-checker: the
admin who requests a refund can never approve it (403). Seed a second
admin before you need one:

```bash
ADMIN_EMAIL=second@example.com ADMIN_PASSWORD='...' ADMIN_NAME='Second Admin' npm run seed:admin
```

`seed:admin` is idempotent per email, so this creates/updates that
account without touching the first. Disabling an admin
(`admins.is_active = false`) cuts access on the next request, not at
token expiry: every admin request re-checks the admin row in the DB.

**Refunds.** Request (maker) -> approve (checker) -> Paystack
`POST /refund` for the full charged amount, so the contributor gets the
whole charge back including the grossed-up fee they covered (GHc101.99
back on a GHc100 contribution). Paystack keeps its processing fee on
refunds: Star Legends absorbs that fee, recorded on the refund row
(`feeKeptPesewas`) and left standing in the ledger; it is never deducted
from the contributor. `POST /refund` only **queues** the refund
(pending/processing at Paystack), so approval leaves the row
`processing` with the provider refund id and our stable refund
reference stored, and does **not** flip the contribution, ledger, or
campaign raised. Finalization (contribution -> refunded, ledger
reversal `refund (-charged)` + `net_reversal (-net)`, raised drops)
happens only when Paystack confirms: a `refund.processed` webhook that
matches the stored provider id/reference **and** the amount on a
`processing` row, or the refund sweeper fetching the refund and finding
it processed. A webhook for a pending/failed row, an unmatched webhook,
or an amount mismatch is audit-flagged only; it can never bypass
maker-checker. `refund.pending`/`.processing`/`.needs-attention`
webhooks record the provider state; `refund.failed` moves only a
matched processing row to `failed`. Approval claims the row atomically
(pending/failed -> processing) before the provider call, so concurrent
approves cannot double-refund; approving a processed refund is an
idempotent no-op. Every attempt sends the row's stable
`provider_reference` (`sl_refund_...`) as the refund `reference`: a 409
duplicate fetches the existing refund by that reference and adopts its
state, a timeout/ambiguous outcome stays `processing` for the sweeper
(never `failed`, never a second refund), and a definitive refusal
marks `failed` (retryable by approving again, same reference) with no
ledger reversal. A provider response whose amount differs from the
refund amount is `failed` + audit, never finalized. Rejected requests
free the contribution for a fresh request; a failed one must be
retried, not duplicated.

**Reconciliation.** `GET /admin/reconciliation` or `npm run reconcile`
compares successful+refunded contributions against Paystack's
transaction list **and** refund list (our `sl_*` references, 100/page
each, capped at 20 pages each with `truncated: true` when either cap
bites). Paystack marks a refunded transaction `reversed` while the
reversal is in flight: that is accepted for locally refunded
contributions and while a local refund is still processing (reversal
pending is expected, not a mismatch), and flagged
`refunded_in_paystack_not_local` against a local success with no
processing refund. Processed Paystack refund objects carrying our
refund reference must be reflected as local processed refunds
(`paystack_refund_not_local`), and local processed refunds must appear
at Paystack (`local_refund_missing_in_paystack`). Other mismatches:
credited locally but missing/not-success at Paystack, amount mismatch,
fee mismatch over 1 pesewa, Paystack success never credited locally.
Read-only; it never fixes anything. Script exit codes: 0 clean and
complete, 2 mismatches, **3 truncated comparison (even with zero
mismatches; takes precedence over 2)**, 1 not configured/error. Run it
daily from cron and alert on non-zero.

**Lost-webhook + refund sweepers.** `npm run sweep:pending` re-verifies
initiated/pending contributions older than `SWEEP_MIN_AGE_MINUTES`
(default 10) and credits through the same shared credit path as the
webhook, marks failed/abandoned when Paystack says so, and leaves
pending/transient rows for the next run. It also resolves stale
`processing` refunds (queued at Paystack, webhook lost, approve timed
out, or API crashed mid-approve) by fetching each from Paystack by its
stable reference and finalizing/failing through the same guarded path
as the webhook; `npm run sweep:refunds` runs that half alone. The
refund sweeper never creates a refund, so recovery cannot
double-refund. Idempotent; run from cron (e.g. every 15 minutes).
Summaries are counts only.

**PII.** Admin contribution lists mask phone (`233•••1234`) and email
(`a•••@example.com`) and are paginated (default 50, max 200, with
`total`), as are admin campaigns, refund requests, and the audit list.
Full phone/email come only from `GET /admin/contributions/:id/reveal`,
and every reveal writes an audit entry naming the admin; if the audit
write fails, the reveal fails closed and returns no PII.

**Abuse limits.** Contribute is rate-limited per IP (default 10/hour)
and per phone (default 5/hour), env-tunable via
`CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR` / `CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR`,
returning 429 `RATE_LIMITED`. Both limiters are in-memory/per-process in
v1: with multiple API instances the effective limit multiplies. Move to
a shared store before scaling out. Ghana mobile NAT may justify raising
the IP limit; the phone limit is the tighter control.

**Config guards.** Boot fails loud (field names only, never values) on:
production with a non-`sk_live_` Paystack secret, a live secret outside
production, non-https `PUBLIC_UI_URL` in production,
`PAYSTACK_API_BASE_URL` outside the allowlist (`https://api.paystack.co`,
plus localhost mocks outside production only), a missing
`UI_PROXY_SECRET` in production, or a `UI_PROXY_SECRET` under 32
characters. The secret key is sent as a Bearer token to that origin, so
it must never point anywhere else.
`TRUST_PROXY` defaults to false: `X-Forwarded-For` only decides
`request.ip` when it is set true behind a real proxy.

**Trusted UI proxy (rate-limit identity).** The UI calls this API
server-side, so socket IPs would collapse every visitor into one
rate-limit bucket. The UI server must send `x-sl-ui-secret:
<UI_PROXY_SECRET>` and `x-sl-client-ip: <visitor IP>` on proxied
requests; with a timing-safe secret match and a valid client IP, that
IP keys the register/login/password/claim/avatar and contribute rate
limits (and audit-log IPs), taking precedence over `TRUST_PROXY`.
Without a matching secret the headers are ignored: forwarded headers
are never trusted on their own. `UI_PROXY_SECRET` is optional in
development, required in production (min 32 chars), same value in the
UI server's env, never exposed to browsers. Login failures are also
throttled per normalized email (10 failed / 15 min, then generic 429;
success clears; unknown emails count too, so no enumeration), and
claim/password failures per user the same way. All in-memory/per-process
in v1, like the other limiters.

**Disputes.** `charge.dispute.create`/`.resolve` webhooks are recorded
in `disputes` and audit-logged. A dispute never auto-reverses the
ledger; `resolved_lost` is reconciled by an admin (refund flow or manual
adjustment), because the money movement timing is Paystack's, not ours.

**Receipts.** SMS needs `ARKESEL_API_KEY` + `ARKESEL_SENDER_ID`; email
needs `RESEND_API_KEY` + `RECEIPT_FROM_EMAIL` (`RESEND_FROM_EMAIL` still
accepted). Unconfigured channels log skipped with the reference only and
send nothing. Receipt failures never roll back a payment.

## Phase 4: user accounts, personal space, leaderboards

**Accounts.** Contributors can register (`POST /users/register`) and log
in with email + password. Registration returns `201 { token, user }`
(they are signed in immediately); `user` is
`{ id, email, displayName, username, avatarUrl, leaderboardOptOut, createdAt }`.
The username is auto-generated from the display name (slug, numeric
suffix on collision: `ama_serwaa`, `ama_serwaa2`) and can be changed via
`PATCH /users/me`. User tokens carry `role: "user"` and live 7 days;
admin tokens now carry `role: "admin"`. The two roles are never
interchangeable, and a role-less token (minted before Phase 4) is
rejected by both guards, so deploying Phase 4 logs existing admins out
once. Disabling a user (`users.is_active = false`) cuts their token on
the next request. User tokens carry a `tv` claim (`users.token_version`,
default 0; a missing `tv` reads as 0): password change increments the
column in the same update, so every previously issued token is revoked
on its next request, and the response `{ success: true, token }`
carries a fresh token for the UI to rotate its cookie to. Username,
display-name, leaderboard-opt-out, avatar and password changes are
audit-logged. Display names and usernames that impersonate the
platform are rejected: normalized (accents/leetspeak folded,
non-alphanumerics and trailing digits stripped) names containing
`starlegends`, `admin`, `support`, `official`, `moderator`,
`sprintelex` or `paystack`, or equalling a reserved route word, are
blocked for both fields; bidi/zero-width control characters in a
display name are rejected outright. An auto-generated username from a
reserved display name falls back to `user_<random>`, never a
platform-looking slug.
Campaign creation stays admin-only: an account is a personal space,
not an organizer account.

**Guest contribution stays.** `POST /campaigns/:slug/contributions`
accepts an optional user Bearer token: a valid one links the
contribution (`contributions.user_id`); no token, an invalid/expired
token, an admin token or a disabled user all contribute as guest. It
never blocks payment. Creation and replay responses carry
`linkedToAccount`. An idempotency-key replay by a signed-in user of
their identical guest-created attempt links it to their account; a
replay of an account-linked contribution by anyone else (or as guest)
is a generic 409 with no checkout URL. Claim remains for past
successful guest gifts.
Past guest gifts are claimed with `POST /users/me/claim`
`{ reference, phone }`: the contribution must be successful, unclaimed,
and the phone must match the stored (normalized) number. Every failure
returns the identical generic error so the endpoint is not an oracle
for which references exist or which phone paid. Claims are
rate-limited and audit-logged (no phone/email in the audit metadata).

**Personal space.** `GET /users/me/contributions` (paginated, own
rows only, intended + charged pesewas, status, reference, anonymous
flag) and `GET /users/me/stats` (successful intended total including
anonymous gifts, count, distinct campaigns, member since, badges:
`first_contribution`, `total_100`/`total_500`/`total_1000` at
GHc100/500/1000 given, `count_5`/`count_10`, each `{ id, label, earned }`).

**Leaderboards.** `GET /leaderboards/global` and
`GET /campaigns/:slug/leaderboard`, `?period=all|month` (default
`all`), top 50. Only successful, non-anonymous, account-linked
contributions count, and only for users who have not opted out
(`leaderboardOptOut`, default visible) and are active. Amounts are
intended pesewas. `month` is the current calendar month in
Africa/Accra, bounded in SQL on `coalesce(paid_at, created_at)`.
Order is deterministic: total desc, count desc, earliest first
contribution asc, username asc; `rank` is the position in that order.
The public profile (`GET /users/:username`) shows display name,
username, avatar, member since, and a total/badges computed on
non-anonymous giving only, so an anonymous gift never moves a public
number; opted-out users show `totalGivenPesewas: null` and no badges.
No public response contains an email or phone number.

**Avatars.** `POST /users/me/avatar` takes one multipart file field
(named `file`): JPEG, PNG or WebP decided by magic bytes (never the
declared type), max 2 MB (413 over, 415 wrong type). EXIF/GPS/XMP/text
metadata is stripped before storage. Files live under
`<UPLOADS_DIR>/avatars/` (default `uploads/avatars/`, gitignored) with
random names and are served by `GET /uploads/avatars/:file` with the
correct content type, `nosniff`, CSP `default-src 'none'; sandbox` and
`Cache-Control: public, max-age=86400` (not immutable, so a bad upload
stays retractable); replacing or
deleting an avatar deletes the old file. `avatarUrl` values are API
paths (`/uploads/avatars/<file>`); the UI prefixes the API origin.
**Production note:** local disk is a single-instance store. Before
scaling out or deploying on an ephemeral filesystem, move avatars to
object storage (Supabase Storage / S3) and keep only the URL in the DB.

## Money rules

- All amounts are **integer pesewas**. Never floats, never cedis.
- One Star Legends account receives everything. No subaccounts, no splits.
- The contributor covers Paystack's 1.95% fee on top, so the full
  intended amount reaches the drive:
  `charge = ceil(amount_pesewas / 0.9805)`
  (give GHc100.00, charged GHc101.99, drive credited GHc100.00).
  Campaign progress counts the intended amount, never the grossed-up charge.
- Transactions are created server-side; amounts are never trusted from
  the browser. The Paystack webhook is the source of truth, and every
  payment is verified server-to-server (amount, currency, reference)
  before it counts as paid.
- Unique contribution reference + idempotency key: retries and duplicate
  webhooks can never double-count.
- `ledger_entries` is append-only. Campaign totals are sums over the
  ledger, never a hand-incremented counter. Provider fees recorded are
  Paystack's actuals, not estimates.
- Keep-what-you-raise: no automatic refunds if a target is missed.
  Refunds are admin-only, maker-checker approved, and ledger-adjusted.
  The contributor is refunded the full charge; Paystack keeps its fee,
  which the platform absorbs (see Phase 3 above).
- Overfunding past the target is allowed; an admin closes a drive manually.

## Layout

```
src/
  index.ts          Fastify server, / and /health
  config/env.ts     Zod-validated environment (fails loud, never logs values)
  db/schema.ts      Drizzle Postgres schema (core tables)
  db/index.ts       Lazy database client
  lib/money.ts      Gross-up formula, fee constants, GHS formatting
  lib/paystack.ts   Paystack initialize/verify + webhook signature check
  lib/receipts.ts   Arkesel SMS / Resend email receipts (config-gated)
  lib/contributions.ts Recent-contributor + admin contribution queries
  lib/credit.ts      Shared verified-payment credit path (webhook + sweeper)
  lib/refunds.ts     Refund finalization + ledger reversal
  lib/reconciliation.ts Ledger vs Paystack comparison (read-only)
  lib/sweep.ts       Lost-webhook sweeper
  lib/settings.ts    Platform settings / kill switch
  lib/pagination.ts  Bounded limit/offset parsing
  lib/pii.ts         Phone/email masking for admin lists
  lib/rate-limit.ts  In-memory per-phone limiter + per-account failure throttle
  lib/client-ip.ts   Trusted-UI client-IP resolution for rate limits/audit
  lib/auth.ts       Role-separated JWT guards (admin/user) + optional-user resolve
  lib/users.ts      User shapes, username slugs, badges, stats, leaderboards
  lib/avatars.ts    Avatar magic-byte sniff, metadata strip, disk storage
  lib/campaigns.ts  Slug generation, campaign queries + response shape
  lib/errors.ts     Consistent error shape + handler
  lib/audit.ts      Best-effort audit_log writes
  routes/auth.ts    Admin login / me
  routes/campaigns.ts Public + admin campaign endpoints
  routes/contributions.ts Contribute, status, admin contribution list
  routes/webhooks.ts Paystack webhook (raw-body signature, verify, ledger, disputes/refunds)
  routes/admin.ts    Settings, dashboard, audit, reconciliation endpoints
  routes/refunds.ts  Maker-checker refund endpoints
  routes/users.ts    Register/login, profile, avatar, claim, stats, leaderboards
  scripts/seed-admin.ts  npm run seed:admin
  scripts/reconcile.ts   npm run reconcile
  scripts/sweep-pending.ts npm run sweep:pending (contributions + refunds)
  scripts/sweep-refunds.ts npm run sweep:refunds
docker-compose.yml  Local Postgres 16 for development
drizzle.config.ts   Migration config
.env.example        Required environment variables (placeholders only)
```
