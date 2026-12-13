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
