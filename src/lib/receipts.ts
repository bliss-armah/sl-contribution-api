import type { FastifyBaseLogger } from 'fastify';
import { env, receiptFromEmail } from '../config/env.js';
import { formatGhs } from './money.js';

/**
 * Contributor receipts: Arkesel SMS + Resend email, each only when
 * fully configured (SMS needs ARKESEL_API_KEY + ARKESEL_SENDER_ID,
 * email needs RESEND_API_KEY + RECEIPT_FROM_EMAIL). Unconfigured
 * channels log "receipt skipped, not configured" with the reference
 * only (no personal data) and send nothing; receipts are never
 * fake-sent.
 *
 * Receipt content is minimal because the phone/email are unverified
 * typed values: amount, campaign title, reference, date. Nothing else.
 *
 * sendReceipts never throws: it runs after the payment-success
 * transaction has committed, and a receipt failure must not roll
 * back or mask a successful payment. Failures log the reference only.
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
  /** When the payment was confirmed; defaults to now. */
  paidAt?: Date;
}

function formatReceiptDate(date: Date): string {
  // Ghana time, explicit zone so a UTC server does not print a date
  // the contributor would not recognise.
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Africa/Accra',
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(date);
}

export function buildSmsReceipt(input: ReceiptInput): string {
  const date = formatReceiptDate(input.paidAt ?? new Date());
  return (
    `Star Legends: your contribution of ${formatGhs(input.amountPesewas)} ` +
    `to "${input.campaignTitle}" was received on ${date}. ` +
    `Ref: ${input.reference}. Thank you.`
  );
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function buildEmailReceipt(input: ReceiptInput): {
  subject: string;
  text: string;
  html: string;
} {
  const date = formatReceiptDate(input.paidAt ?? new Date());
  const amount = formatGhs(input.amountPesewas);
  const subject = `Contribution received: ${input.campaignTitle}`;
  const text =
    `Hello ${input.contributorName},\n\n` +
    `Your contribution of ${amount} to "${input.campaignTitle}" ` +
    `was received on ${date}.\n` +
    `Reference: ${input.reference}\n\n` +
    `Thank you for supporting this cause.\nStar Legends`;
  const html =
    `<p>Hello ${escapeHtml(input.contributorName)},</p>` +
    `<p>Your contribution of <strong>${escapeHtml(amount)}</strong> to ` +
    `&quot;${escapeHtml(input.campaignTitle)}&quot; was received on ` +
    `${escapeHtml(date)}.</p>` +
    `<p>Reference: ${escapeHtml(input.reference)}</p>` +
    `<p>Thank you for supporting this cause.<br>Star Legends</p>`;
  return { subject, text, html };
}

async function sendSmsReceipt(input: ReceiptInput): Promise<void> {
  const response = await fetch('https://sms.arkesel.com/api/v2/sms/send', {
    method: 'POST',
    headers: {
      'api-key': env.ARKESEL_API_KEY as string,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      sender: env.ARKESEL_SENDER_ID as string,
      message: buildSmsReceipt(input),
      recipients: [input.contributorPhone],
    }),
    signal: AbortSignal.timeout(RECEIPT_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`Arkesel SMS rejected (HTTP ${response.status})`);
  }
}

async function sendEmailReceipt(input: ReceiptInput): Promise<void> {
  const email = buildEmailReceipt(input);
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY as string}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: receiptFromEmail as string,
      to: [input.contributorEmail],
      subject: email.subject,
      text: email.text,
      html: email.html,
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

  if (env.ARKESEL_API_KEY && env.ARKESEL_SENDER_ID) {
    jobs.push({ channel: 'sms', run: () => sendSmsReceipt(input) });
  } else {
    log.info(
      { reference: input.reference, channel: 'sms' },
      'receipt skipped, not configured',
    );
  }

  if (env.RESEND_API_KEY && receiptFromEmail && input.contributorEmail) {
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
