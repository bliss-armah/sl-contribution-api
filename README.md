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

```bash
npm install
cp .env.example .env   # fill in values; /health works without them
npm run dev            # tsx watch, http://localhost:4000
```

Other scripts:

```bash
npm run build       # tsc -> dist/
npm start           # node dist/index.js
npm run typecheck   # tsc --noEmit
npm run db:generate # generate a migration from src/db/schema.ts
npm run db:migrate  # apply migrations (needs DATABASE_URL)
```

Endpoints so far: `GET /` (service name/version), `GET /health`.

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
  index.ts        Fastify server, / and /health
  config/env.ts   Zod-validated environment (fails loud, never logs values)
  db/schema.ts    Drizzle Postgres schema (core tables)
  db/index.ts     Lazy database client
  lib/money.ts    Gross-up formula and fee constants
drizzle.config.ts Migration config
.env.example      Required environment variables (placeholders only)
```
