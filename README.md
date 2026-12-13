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
| GET | `/campaigns` | - | `{ campaigns: [...] }`, active only, newest first |
| GET | `/campaigns/:slug` | - | `{ campaign }`; 404 unless active |
| GET | `/admin/campaigns` | Bearer | all statuses, newest first |
| POST | `/admin/campaigns` | Bearer | 201 `{ campaign }`; slug auto-generated from title |
| PATCH | `/admin/campaigns/:id` | Bearer | partial update; slug never changes |

Create campaign body: `title` (3-120), `story` (min 20),
`targetAmountPesewas` (positive integer), `deadline` (ISO datetime, must
be in the future), optional `status`
(`draft`|`active`|`paused`|`closed`, default `draft`), `photoUrl`,
`category`. PATCH accepts any subset of the same fields.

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
- Overfunding past the target is allowed; an admin closes a drive manually.

## Layout

```
src/
  index.ts          Fastify server, / and /health
  config/env.ts     Zod-validated environment (fails loud, never logs values)
  db/schema.ts      Drizzle Postgres schema (core tables)
  db/index.ts       Lazy database client
  lib/money.ts      Gross-up formula and fee constants
  lib/auth.ts       JWT payload types + authenticate preHandler
  lib/campaigns.ts  Slug generation, campaign queries + response shape
  lib/errors.ts     Consistent error shape + handler
  lib/audit.ts      Best-effort audit_log writes
  routes/auth.ts    Admin login / me
  routes/campaigns.ts Public + admin campaign endpoints
  scripts/seed-admin.ts  npm run seed:admin
docker-compose.yml  Local Postgres 16 for development
drizzle.config.ts   Migration config
.env.example        Required environment variables (placeholders only)
```
