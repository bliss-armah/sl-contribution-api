import { and, desc, eq, sql } from 'drizzle-orm';
import { getDb } from '../db/index.js';
import { campaigns, contributions, type Campaign } from '../db/schema.js';
import type { Pagination } from './pagination.js';

/** Public/API shape of a campaign. Amounts are integer pesewas (numbers). */
export interface CampaignResponse {
  id: string;
  slug: string;
  title: string;
  story: string;
  photoUrl: string | null;
  category: string | null;
  targetAmountPesewas: number;
  raisedAmountPesewas: number;
  contributorCount: number;
  deadline: string | null;
  status: Campaign['status'];
  createdAt: string;
  updatedAt: string;
}

interface CampaignRow {
  campaign: Campaign;
  raisedAmountPesewas: number | string;
  contributorCount: number | string;
}

/**
 * Campaigns with raised total + contributor count aggregated in SQL over
 * successful contributions only (amount_pesewas, the intended amount,
 * never the grossed-up charge). No stored counter to drift.
 */
function campaignQuery() {
  return getDb()
    .select({
      campaign: campaigns,
      raisedAmountPesewas: sql<number>`coalesce(sum(${contributions.amountPesewas}), 0)::bigint`,
      contributorCount: sql<number>`count(${contributions.id})::int`,
    })
    .from(campaigns)
    .leftJoin(
      contributions,
      and(
        eq(contributions.campaignId, campaigns.id),
        eq(contributions.status, 'success'),
      ),
    )
    .groupBy(campaigns.id);
}

function toResponse(row: CampaignRow): CampaignResponse {
  const c = row.campaign;
  return {
    id: c.id,
    slug: c.slug,
    title: c.title,
    story: c.story,
    photoUrl: c.photoUrl,
    category: c.category,
    // bigint mode:'number' already yields a JS number; Number() is a
    // belt-and-braces guard so JSON never sees a BigInt.
    targetAmountPesewas: Number(c.targetPesewas),
    raisedAmountPesewas: Number(row.raisedAmountPesewas),
    contributorCount: Number(row.contributorCount),
    deadline: c.deadline ? c.deadline.toISOString() : null,
    status: c.status,
    createdAt: c.createdAt.toISOString(),
    updatedAt: c.updatedAt.toISOString(),
  };
}

export async function listCampaigns(
  filter: 'public' | 'admin',
): Promise<CampaignResponse[]> {
  const query = campaignQuery();
  const rows =
    filter === 'public'
      ? await query
          .where(eq(campaigns.status, 'active'))
          .orderBy(desc(campaigns.createdAt))
      : await query.orderBy(desc(campaigns.createdAt));
  return rows.map(toResponse);
}

/** Paginated admin campaign list with total (Phase 3). */
export async function listCampaignsPage(
  pagination: Pagination,
): Promise<{ campaigns: CampaignResponse[]; total: number }> {
  const [countRow] = await getDb()
    .select({ total: sql<number>`count(*)::int` })
    .from(campaigns);
  const rows = await campaignQuery()
    .orderBy(desc(campaigns.createdAt))
    .limit(pagination.limit)
    .offset(pagination.offset);
  return {
    campaigns: rows.map(toResponse),
    total: Number(countRow?.total ?? 0),
  };
}

export async function getCampaignBySlug(
  slug: string,
): Promise<CampaignResponse | undefined> {
  const rows = await campaignQuery().where(
    and(eq(campaigns.slug, slug), eq(campaigns.status, 'active')),
  );
  return rows[0] ? toResponse(rows[0]) : undefined;
}

export async function getCampaignById(
  id: string,
): Promise<CampaignResponse | undefined> {
  const rows = await campaignQuery().where(eq(campaigns.id, id));
  return rows[0] ? toResponse(rows[0]) : undefined;
}

/** "Help Ama's School Fees!" -> "help-amas-school-fees" */
export function slugifyTitle(title: string): string {
  const slug = title
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '') // strip diacritics
    .toLowerCase()
    .replace(/['’]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80)
    .replace(/-+$/g, '');
  return slug || 'campaign';
}

/** First free slug for a title: base, base-2, base-3, ... */
export async function uniqueSlug(title: string): Promise<string> {
  const base = slugifyTitle(title);
  const db = getDb();
  for (let attempt = 1; attempt <= 100; attempt++) {
    const candidate = attempt === 1 ? base : `${base}-${attempt}`;
    const existing = await db
      .select({ id: campaigns.id })
      .from(campaigns)
      .where(eq(campaigns.slug, candidate))
      .limit(1);
    if (existing.length === 0) return candidate;
  }
  // Extremely unlikely; fall back to a timestamp suffix rather than fail.
  return `${base}-${Date.now()}`;
}
