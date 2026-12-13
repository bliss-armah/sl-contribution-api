import { and, desc, eq, sql } from 'drizzle-orm';
import { getDb } from '../db/index.js';
import { contributions, paymentTransactions } from '../db/schema.js';

/**
 * Read models for contributions. Public shapes never carry phone or
 * email; the admin shape is the only one that does.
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
  phone: string;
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

/** Full contribution list for admins, newest first. */
export async function adminContributions(
  campaignId: string,
): Promise<AdminContribution[]> {
  const rows = await getDb()
    .select({
      id: contributions.id,
      reference: contributions.reference,
      contributorName: contributions.contributorName,
      contributorPhone: contributions.contributorPhone,
      contributorEmail: contributions.contributorEmail,
      isAnonymous: contributions.isAnonymous,
      message: contributions.message,
      amountPesewas: contributions.amountPesewas,
      chargedPesewas: contributions.chargedPesewas,
      feePesewas: paymentTransactions.providerFeePesewas,
      status: contributions.status,
      createdAt: contributions.createdAt,
      paidAt: contributions.paidAt,
    })
    .from(contributions)
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.contributionId, contributions.id),
    )
    .where(eq(contributions.campaignId, campaignId))
    // Newest contribution first; for a contribution with several
    // transaction rows, its latest transaction sorts first and the
    // dedupe below keeps that row's fee.
    .orderBy(
      desc(contributions.createdAt),
      desc(paymentTransactions.createdAt),
    );

  const seen = new Set<string>();
  const deduped = rows.filter((row) => {
    if (seen.has(row.id)) return false;
    seen.add(row.id);
    return true;
  });

  return deduped.map((row) => {
    const amountPesewas = Number(row.amountPesewas);
    const chargedPesewas = Number(row.chargedPesewas);
    const feePesewas =
      row.feePesewas === null ? null : Number(row.feePesewas);
    return {
    id: row.id,
    reference: row.reference,
    name: row.contributorName,
    phone: row.contributorPhone,
    email: row.contributorEmail,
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
  });
}
