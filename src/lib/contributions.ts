import { and, desc, eq, inArray, sql } from 'drizzle-orm';
import { getDb } from '../db/index.js';
import { contributions, paymentTransactions } from '../db/schema.js';
import type { Pagination } from './pagination.js';
import { maskEmail, maskPhone } from './pii.js';

/**
 * Read models for contributions. Public shapes never carry phone or
 * email; the admin shape carries them masked (reveal is audited).
 */

export interface RecentContributor {
  name: string;
  /** Intended amount, never the grossed-up charge. */
  amountPesewas: number;
  message: string | null;
  createdAt: string;
}

/** Latest 20 successful contributors, anonymous ones fully masked. */
export async function recentContributors(
  campaignId: string,
): Promise<RecentContributor[]> {
  const rows = await getDb()
    .select({
      contributorName: contributions.contributorName,
      isAnonymous: contributions.isAnonymous,
      message: contributions.message,
      amountPesewas: contributions.amountPesewas,
      createdAt: contributions.createdAt,
    })
    .from(contributions)
    .where(
      and(
        eq(contributions.campaignId, campaignId),
        eq(contributions.status, 'success'),
      ),
    )
    // Most recently PAID first; createdAt only breaks the tie for
    // rows without a paid_at.
    .orderBy(
      desc(
        sql`coalesce(${contributions.paidAt}, ${contributions.createdAt})`,
      ),
    )
    .limit(20);

  return rows.map((row) => ({
    name: row.isAnonymous ? 'Anonymous' : row.contributorName,
    amountPesewas: Number(row.amountPesewas),
    // An anonymous contributor's message could identify them; hide it.
    message: row.isAnonymous ? null : row.message,
    createdAt: row.createdAt.toISOString(),
  }));
}

export interface AdminContribution {
  id: string;
  reference: string;
  name: string;
  /** Masked (233•••1234); full value via the audited reveal endpoint. */
  phone: string;
  /** Masked (a•••@example.com); full value via reveal. */
  email: string | null;
  anonymous: boolean;
  message: string | null;
  amountPesewas: number;
  chargedPesewas: number;
  /** Actual Paystack fee once verified; null before success. */
  feePesewas: number | null;
  /**
   * True when a verified success's net (charged - actual fee) landed
   * more than a pesewa from the intended amount. Mirrors the
   * payment.fee_drift audit entry written at credit time.
   */
  feeDrift: boolean;
  status: string;
  createdAt: string;
  paidAt: string | null;
}

/**
 * Admin contribution list for one campaign, newest first, paginated.
 * Phone/email are MASKED here by default (Phase 3); full values come
 * only from GET /admin/contributions/:id/reveal, which audit-logs
 * every reveal. A list view must never be a PII harvesting surface.
 */
export async function adminContributions(
  campaignId: string,
  pagination: Pagination,
): Promise<{ contributions: AdminContribution[]; total: number }> {
  const [countRow] = await getDb()
    .select({ total: sql<number>`count(*)::int` })
    .from(contributions)
    .where(eq(contributions.campaignId, campaignId));
  const total = Number(countRow?.total ?? 0);

  const rows = await getDb()
    .select()
    .from(contributions)
    .where(eq(contributions.campaignId, campaignId))
    .orderBy(desc(contributions.createdAt))
    .limit(pagination.limit)
    .offset(pagination.offset);
  if (rows.length === 0) return { contributions: [], total };

  // Latest payment transaction fee per contribution on this page.
  const txRows = await getDb()
    .select({
      contributionId: paymentTransactions.contributionId,
      feePesewas: paymentTransactions.providerFeePesewas,
    })
    .from(paymentTransactions)
    .where(
      inArray(
        paymentTransactions.contributionId,
        rows.map((row) => row.id),
      ),
    )
    .orderBy(desc(paymentTransactions.createdAt));
  const feeByContribution = new Map<string, number | null>();
  for (const tx of txRows) {
    if (!feeByContribution.has(tx.contributionId)) {
      feeByContribution.set(
        tx.contributionId,
        tx.feePesewas === null ? null : Number(tx.feePesewas),
      );
    }
  }

  return {
    total,
    contributions: rows.map((row) => {
      const amountPesewas = Number(row.amountPesewas);
      const chargedPesewas = Number(row.chargedPesewas);
      const feePesewas = feeByContribution.get(row.id) ?? null;
      return {
        id: row.id,
        reference: row.reference,
        name: row.contributorName,
        phone: maskPhone(row.contributorPhone),
        email: maskEmail(row.contributorEmail),
        anonymous: row.isAnonymous,
        message: row.message,
        amountPesewas,
        chargedPesewas,
        feePesewas,
        feeDrift:
          row.status === 'success' &&
          feePesewas !== null &&
          Math.abs(chargedPesewas - feePesewas - amountPesewas) > 1,
        status: row.status,
        createdAt: row.createdAt.toISOString(),
        paidAt: row.paidAt ? row.paidAt.toISOString() : null,
      };
    }),
  };
}
