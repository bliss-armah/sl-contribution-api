import { createHmac, timingSafeEqual } from 'node:crypto';
import { env } from '../config/env.js';

/**
 * Thin Paystack client. One Star Legends account receives everything:
 * no subaccounts, no splits. All amounts integer pesewas, currency GHS.
 *
 * The secret key is read from env at call time and only ever sent as
 * the Authorization header to PAYSTACK_API_BASE_URL. It is never
 * logged, never put in an error, never returned to a client.
 */

const REQUEST_TIMEOUT_MS = 10_000;

export class PaystackError extends Error {
  /** HTTP status from Paystack, when the failure was an HTTP response. */
  readonly status?: number;
  /** True when retrying later could succeed (network, timeout, 5xx,
   * 429, or 404: a just-created transaction may not be visible to
   * verify yet, so 404 is transient, not terminal). */
  readonly retryable: boolean;

  constructor(message: string, options?: { status?: number; retryable?: boolean }) {
    super(message);
    this.name = 'PaystackError';
    this.status = options?.status;
    this.retryable = options?.retryable ?? false;
  }
}

function isRetryableStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 404;
}

function baseUrl(): string {
  return env.PAYSTACK_API_BASE_URL.replace(/\/+$/, '');
}

function requireSecret(): string {
  const secret = env.PAYSTACK_SECRET_KEY;
  if (!secret) {
    // Callers check configuration first and return 503; reaching here
    // is a programming error, and it must fail loud, not charge.
    throw new PaystackError('PAYSTACK_SECRET_KEY is not configured');
  }
  return secret;
}

async function paystackFetch(path: string, init: RequestInit): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(`${baseUrl()}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${requireSecret()}`,
        'Content-Type': 'application/json',
        ...(init.headers ?? {}),
      },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    // Network failure or timeout. The provider may or may not have
    // acted; callers treat this as retryable/ambiguous, never success.
    throw new PaystackError('Paystack request failed (network or timeout)', {
      retryable: true,
    });
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new PaystackError('Paystack returned a non-JSON response', {
      status: response.status,
      retryable: isRetryableStatus(response.status),
    });
  }

  const ok =
    response.ok &&
    typeof body === 'object' &&
    body !== null &&
    (body as { status?: unknown }).status === true;
  if (!ok) {
    // Provider message is deliberately not propagated: it can echo
    // request data, and clients get a clean generic error instead.
    throw new PaystackError(`Paystack request rejected (HTTP ${response.status})`, {
      status: response.status,
      retryable: isRetryableStatus(response.status),
    });
  }
  return body;
}

export interface InitializeResult {
  authorizationUrl: string;
  accessCode: string | null;
  reference: string;
}

export async function initializeTransaction(input: {
  email: string;
  /** Grossed-up amount actually charged, integer pesewas. */
  amountPesewas: number;
  reference: string;
  callbackUrl: string;
  metadata: { campaignId: string; contributionId: string };
}): Promise<InitializeResult> {
  const body = (await paystackFetch('/transaction/initialize', {
    method: 'POST',
    body: JSON.stringify({
      email: input.email,
      amount: input.amountPesewas,
      reference: input.reference,
      currency: 'GHS',
      callback_url: input.callbackUrl,
      channels: ['mobile_money', 'card'],
      metadata: input.metadata,
    }),
  })) as { data?: Record<string, unknown> };

  const data = body.data ?? {};
  const authorizationUrl = data.authorization_url;
  const reference = data.reference;
  if (typeof authorizationUrl !== 'string' || authorizationUrl.length === 0) {
    throw new PaystackError('Paystack initialize returned no authorization_url', {
      retryable: true,
    });
  }
  if (typeof reference !== 'string' || reference !== input.reference) {
    throw new PaystackError('Paystack initialize returned a mismatched reference', {
      retryable: true,
    });
  }
  return {
    authorizationUrl,
    accessCode: typeof data.access_code === 'string' ? data.access_code : null,
    reference,
  };
}

export interface VerifyResult {
  status: string;
  /** Amount charged, integer pesewas. */
  amountPesewas: number;
  currency: string;
  reference: string;
  /** Actual provider fee in pesewas, from Paystack's record. */
  feesPesewas: number | null;
  channel: string | null;
  paidAt: string | null;
  gatewayResponse: string | null;
}

/**
 * Server-to-server verification. A webhook alone never marks a
 * contribution paid; this record must agree on status, amount,
 * currency, and reference first (checked by the caller).
 */
export async function verifyTransaction(reference: string): Promise<VerifyResult> {
  const body = (await paystackFetch(
    `/transaction/verify/${encodeURIComponent(reference)}`,
    { method: 'GET' },
  )) as { data?: Record<string, unknown> };

  const data = body.data ?? {};
  const amount = data.amount;
  const fees = data.fees;
  return {
    status: typeof data.status === 'string' ? data.status : '',
    amountPesewas:
      typeof amount === 'number' && Number.isSafeInteger(amount) ? amount : -1,
    currency: typeof data.currency === 'string' ? data.currency : '',
    reference: typeof data.reference === 'string' ? data.reference : '',
    feesPesewas:
      typeof fees === 'number' && Number.isSafeInteger(fees) && fees >= 0
        ? fees
        : null,
    channel: typeof data.channel === 'string' ? data.channel : null,
    paidAt: typeof data.paid_at === 'string' ? data.paid_at : null,
    gatewayResponse:
      typeof data.gateway_response === 'string' ? data.gateway_response : null,
  };
}

/**
 * Verify x-paystack-signature: HMAC-SHA512 hex of the RAW request
 * body, keyed with the secret key. Must be given the exact bytes
 * received; re-serialized JSON will not match. Timing-safe compare.
 */
export function verifyWebhookSignature(
  rawBody: Buffer,
  signatureHeader: string | string[] | undefined,
): boolean {
  const secret = env.PAYSTACK_SECRET_KEY;
  if (!secret) return false;
  if (typeof signatureHeader !== 'string' || signatureHeader.length === 0) {
    return false;
  }
  const expected = createHmac('sha512', secret).update(rawBody).digest();
  let provided: Buffer;
  try {
    provided = Buffer.from(signatureHeader.trim(), 'hex');
  } catch {
    return false;
  }
  // timingSafeEqual throws on length mismatch; a wrong-length
  // signature is simply invalid. (Length is not secret-dependent.)
  if (provided.length !== expected.length) return false;
  return timingSafeEqual(provided, expected);
}

export interface RefundResult {
  /** Paystack refund id (numeric upstream, kept as string). */
  providerRefundId: string | null;
  /** Reference Paystack returned for the refund, when it sends one. */
  providerRefundReference: string | null;
  /** Amount Paystack says it will return, integer pesewas, if present. */
  amountPesewas: number | null;
  /** Provider-side state: pending | processing | needs-attention |
   * processed | failed (POST /refund only queues; processed is
   * confirmed later by webhook or by fetching the refund). */
  status: string;
  /** Transaction (contribution) reference, when the payload carries it. */
  transactionReference: string | null;
}

function parseRefund(data: Record<string, unknown>): RefundResult {
  const id = data.id;
  const amount = data.amount;
  const transaction = data.transaction;
  let transactionReference: string | null = null;
  if (
    typeof transaction === 'object' &&
    transaction !== null &&
    typeof (transaction as Record<string, unknown>).reference === 'string'
  ) {
    transactionReference = (transaction as Record<string, unknown>)
      .reference as string;
  } else if (typeof data.transaction_reference === 'string') {
    transactionReference = data.transaction_reference;
  }
  return {
    providerRefundId:
      typeof id === 'number' || typeof id === 'string' ? String(id) : null,
    providerRefundReference:
      typeof data.reference === 'string' && data.reference.length > 0
        ? data.reference
        : null,
    amountPesewas:
      typeof amount === 'number' && Number.isSafeInteger(amount)
        ? amount
        : null,
    status: typeof data.status === 'string' ? data.status : '',
    transactionReference,
  };
}

/**
 * Queue a refund for a transaction: POST /refund
 * { transaction: reference, amount: chargedPesewas, reference }.
 * `reference` is OUR stable per-refund-row idempotency reference
 * (refunds.provider_reference), sent unchanged on every attempt so a
 * retry after a timeout/409 can never create a second refund.
 * Full-charge refund: the contributor covered the fee on top, so they
 * get the whole charge back. Paystack keeps its processing fee; that
 * sunk cost is the platform's (see lib/refunds.ts).
 *
 * This call only QUEUES the refund (status pending/processing). It
 * is NOT final: finalization waits for the matched
 * refund.processed webhook or the refund sweeper's fetch.
 */
export async function createRefund(input: {
  reference: string;
  refundReference: string;
  amountPesewas: number;
}): Promise<RefundResult> {
  const body = (await paystackFetch('/refund', {
    method: 'POST',
    body: JSON.stringify({
      transaction: input.reference,
      amount: input.amountPesewas,
      reference: input.refundReference,
    }),
  })) as { data?: Record<string, unknown> };
  return parseRefund(body.data ?? {});
}

/**
 * Fetch one refund: GET /refund/:idOrReference. Accepts the provider
 * refund id or our stable refund reference; used after a 409
 * duplicate and by the refund sweeper to resolve queued/ambiguous
 * refunds without creating a second one.
 */
export async function fetchRefund(
  idOrReference: string,
): Promise<RefundResult> {
  const body = (await paystackFetch(
    `/refund/${encodeURIComponent(idOrReference)}`,
    { method: 'GET' },
  )) as { data?: Record<string, unknown> };
  return parseRefund(body.data ?? {});
}

export interface PaystackRefund extends RefundResult {
  providerRefundId: string | null;
}

export interface RefundPage {
  refunds: PaystackRefund[];
  page: number;
  pageCount: number | null;
  total: number | null;
}

/**
 * One page of GET /refund (newest first upstream). Used by
 * reconciliation to compare processed refund objects against local
 * refunded contributions; the caller caps pages walked. Read-only.
 */
export async function listRefunds(input: {
  page: number;
  perPage: number;
}): Promise<RefundPage> {
  const body = (await paystackFetch(
    `/refund?page=${input.page}&perPage=${input.perPage}`,
    { method: 'GET' },
  )) as { data?: unknown; meta?: Record<string, unknown> };

  const rows = Array.isArray(body.data) ? body.data : [];
  const refunds: PaystackRefund[] = [];
  for (const row of rows) {
    if (typeof row !== 'object' || row === null) continue;
    refunds.push(parseRefund(row as Record<string, unknown>));
  }
  const meta = body.meta ?? {};
  return {
    refunds,
    page: input.page,
    pageCount: typeof meta.pageCount === 'number' ? meta.pageCount : null,
    total: typeof meta.total === 'number' ? meta.total : null,
  };
}

export interface PaystackTransaction {
  reference: string;
  status: string;
  amountPesewas: number;
  feesPesewas: number | null;
  currency: string;
}

export interface TransactionPage {
  transactions: PaystackTransaction[];
  page: number;
  pageCount: number | null;
  total: number | null;
}

/**
 * One page of GET /transaction (newest first upstream). Used by
 * reconciliation; the caller caps how many pages it walks and filters
 * to our sl_* references. Read-only.
 */
export async function listTransactions(input: {
  page: number;
  perPage: number;
}): Promise<TransactionPage> {
  const body = (await paystackFetch(
    `/transaction?page=${input.page}&perPage=${input.perPage}`,
    { method: 'GET' },
  )) as { data?: unknown; meta?: Record<string, unknown> };

  const rows = Array.isArray(body.data) ? body.data : [];
  const transactions: PaystackTransaction[] = [];
  for (const row of rows) {
    if (typeof row !== 'object' || row === null) continue;
    const record = row as Record<string, unknown>;
    if (typeof record.reference !== 'string') continue;
    const amount = record.amount;
    const fees = record.fees;
    transactions.push({
      reference: record.reference,
      status: typeof record.status === 'string' ? record.status : '',
      amountPesewas:
        typeof amount === 'number' && Number.isSafeInteger(amount)
          ? amount
          : -1,
      feesPesewas:
        typeof fees === 'number' && Number.isSafeInteger(fees) && fees >= 0
          ? fees
          : null,
      currency: typeof record.currency === 'string' ? record.currency : '',
    });
  }

  const meta = body.meta ?? {};
  return {
    transactions,
    page: input.page,
    pageCount:
      typeof meta.pageCount === 'number' ? meta.pageCount : null,
    total: typeof meta.total === 'number' ? meta.total : null,
  };
}
