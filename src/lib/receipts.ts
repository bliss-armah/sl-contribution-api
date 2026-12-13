import type { FastifyBaseLogger } from 'fastify';
import { env } from '../config/env.js';
import { formatGhs } from './money.js';

/**
 * Contributor receipts: Arkesel SMS + Resend email, each only when
 * its key is configured. Unconfigured channels log "receipt skipped,
 * not configured" with the reference only (no personal data) and send
 * nothing; receipts are never fake-sent.
 *
 * Receipt content is minimal because the phone/email are unverified
 * typed values: amount, campaign title, reference. Nothing else.
 *
 * This function never throws: it runs after the payment-success
 * transaction has committed, and a receipt failure must not roll
 * back or mask a successful payment.
 */

const RECEIPT_TIMEOUT_MS = 5_000;

export interface ReceiptInput {
  reference: string;
  /** Intended contribution amount, integer pesewas. */
  amountPesewas: number;
  campaignTitle: string;
  contributorName: string;
  contributorPhone: string;
  contributorEmail: string | null;
}

async function sendSmsReceipt(input: ReceiptInput): Promise<void> {
  const response = await fetch('https://sms.arkesel.com/api/v2/sms/send', {
    method: 'POST',
    headers: {
      'api-key': env.ARKESEL_API_KEY as string,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      sender: env.ARKESEL_SENDER_ID ?? 'StarLegends',
      message:
        `Star Legends: your contribution of ${formatGhs(input.amountPesewas)} ` +
        `to "${input.campaignTitle}" was received. Ref: ${input.reference}. Thank you.`,
      recipients: [input.contributorPhone],
    }),
    signal: AbortSignal.timeout(RECEIPT_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`Arkesel SMS rejected (HTTP ${response.status})`);
  }
}

async function sendEmailReceipt(input: ReceiptInput): Promise<void> {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY as string}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: env.RESEND_FROM_EMAIL as string,
      to: [input.contributorEmail],
      subject: `Contribution received: ${input.campaignTitle}`,
      text:
        `Hello ${input.contributorName},\n\n` +
        `Your contribution of ${formatGhs(input.amountPesewas)} to ` +
        `"${input.campaignTitle}" was received.\n` +
        `Reference: ${input.reference}\n\nThank you.\nStar Legends`,
    }),
    signal: AbortSignal.timeout(RECEIPT_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`Resend email rejected (HTTP ${response.status})`);
  }
}

export async function sendReceipts(
  input: ReceiptInput,
  log: FastifyBaseLogger,
): Promise<void> {
  const jobs: Array<{ channel: string; run: () => Promise<void> }> = [];

  if (env.ARKESEL_API_KEY) {
    jobs.push({ channel: 'sms', run: () => sendSmsReceipt(input) });
  } else {
    log.info(
      { reference: input.reference, channel: 'sms' },
      'receipt skipped, not configured',
    );
  }

  if (env.RESEND_API_KEY && env.RESEND_FROM_EMAIL && input.contributorEmail) {
    jobs.push({ channel: 'email', run: () => sendEmailReceipt(input) });
  } else {
    log.info(
      { reference: input.reference, channel: 'email' },
      'receipt skipped, not configured',
    );
  }

  const results = await Promise.allSettled(jobs.map((job) => job.run()));
  results.forEach((result, index) => {
    const channel = jobs[index]?.channel;
    if (result.status === 'fulfilled') {
      log.info({ reference: input.reference, channel }, 'receipt sent');
    } else {
      // Reference + channel only: no phone/email in logs.
      log.error(
        {
          reference: input.reference,
          channel,
          err:
            result.reason instanceof Error
              ? result.reason.message
              : 'unknown receipt error',
        },
        'receipt failed (payment success is unaffected)',
      );
    }
  });
}
