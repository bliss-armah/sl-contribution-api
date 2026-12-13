import { randomBytes } from 'node:crypto';
import { and, asc, desc, eq, sql } from 'drizzle-orm';
import { getDb } from '../db/index.js';
import { contributions, users, type User } from '../db/schema.js';

/**
 * Contributor-account read models (Phase 4).
 *
 * Privacy rules baked in here:
 * - Public shapes (leaderboard, public profile) carry display name,
 *   username and avatar only. Never email, never phone.
 * - Anonymous contributions never count toward any public figure
 *   (leaderboard totals, public-profile total/badges), so an anonymous
 *   gift cannot be inferred from a public aggregate moving.
 * - Leaderboard opt-out removes the user from boards entirely and
 *   nulls the public-profile total / empties its badges.
 * - The owner's own stats DO include their anonymous contributions:
 *   it is their personal space.
 */

export interface PrivateUser {
  id: string;
  email: string;
  displayName: string;
  username: string;
  avatarUrl: string | null;
  leaderboardOptOut: boolean;
  createdAt: string;
}

export function toPrivateUser(user: {
  id: string;
  email: string;
  displayName: string;
  username: string;
  avatarUrl: string | null;
  leaderboardOptOut: boolean;
  createdAt: Date;
}): PrivateUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    username: user.username,
    avatarUrl: user.avatarUrl,
    leaderboardOptOut: user.leaderboardOptOut,
    createdAt: user.createdAt.toISOString(),
  };
}

export const USERNAME_RE = /^[a-z0-9_]{3,30}$/;

/** Names that would shadow routes or confuse support; never assignable. */
export const RESERVED_USERNAMES = new Set([
  'me',
  'login',
  'register',
  'admin',
  'leaderboard',
  'leaderboards',
  'users',
  'user',
  'campaigns',
  'contributions',
  'uploads',
  'settings',
  'health',
  'starlegends',
  'support',
]);

/**
 * Impersonation guard (Phase 4 review, must-fix 4). A name is
 * normalized before checking: accents folded, lowercased, common
 * leetspeak folded (0->o, 1->i, 3->e, 4->a, 5->s, 7->t, @->a, $->s),
 * every non-alphanumeric stripped, trailing digits stripped. So
 * "Star Legends", "star_legends99", "ST4RL3GENDS" and
 * "official-support" all normalize onto a blocked term. A name is
 * blocked when its normalized form CONTAINS a blocked term (not just
 * equals it). Usernames additionally may not equal a reserved route
 * word (normalized, so "login1" is out too); display names may use
 * route words ("Leaderboard" the person is fine, their auto-slug
 * just falls back to user_<random>). This deliberately
 * over-blocks ("Supportive Sam" contains "support"): on a money
 * platform a false positive costs a rename, a false negative costs
 * a contributor sending money to a fake "Star Legends Official".
 */
export const IMPERSONATION_TERMS = [
  'starlegends',
  'admin',
  'support',
  'official',
  'moderator',
  'sprintelex',
  'paystack',
] as const;

const LEET_FOLD: Record<string, string> = {
  '0': 'o',
  '1': 'i',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '@': 'a',
  $: 's',
};

export function normalizeForReservedCheck(value: string): string {
  return value
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9@$]+/g, '')
    .replace(/\d+$/g, '')
    .replace(/[013457@$]/g, (ch) => LEET_FOLD[ch] ?? ch)
    .replace(/[^a-z0-9]+/g, '');
}

/**
 * Both fold orders, because each alone misses a variant: stripping
 * trailing digits first catches "login1"/"admin123" (leet-first
 * turns them into "logini"/"admini2e"), leet-first catches a
 * trailing leet digit that is part of the word ("off1cial" is
 * internal either way; "suppor7" needs the 7 folded to t before the
 * trailing-digit strip would eat it).
 */
function normalizedVariants(value: string): string[] {
  const base = value
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
  const stripFirst = normalizeForReservedCheck(value);
  const leetFirst = base
    .replace(/[013457@$]/g, (ch) => LEET_FOLD[ch] ?? ch)
    .replace(/[^a-z0-9]+/g, '')
    .replace(/\d+$/g, '');
  return [...new Set([stripFirst, leetFirst])];
}

/** True when a name impersonates the platform (display names + usernames). */
export function isImpersonatingName(value: string): boolean {
  return normalizedVariants(value).some((normalized) =>
    IMPERSONATION_TERMS.some((term) => normalized.includes(term)),
  );
}

/** True when a username is unassignable: reserved route word or impersonating. */
export function isReservedUsername(value: string): boolean {
  if (
    normalizedVariants(value).some((normalized) =>
      RESERVED_USERNAMES.has(normalized),
    )
  ) {
    return true;
  }
  return isImpersonatingName(value);
}

/**
 * Bidi overrides / zero-width / other invisible format characters in
 * a display name are a spoofing tool (rendered name != checked name,
 * e.g. an RTL override flipping "official" into a trusted-looking
 * string). They are rejected outright, never silently stripped.
 * Covers C0/C1 controls, soft hyphen, zero-width space/joiners,
 * bidi marks and embeddings/overrides/isolates, word joiner and BOM.
 */
export const INVISIBLE_FORMAT_RE =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;

/**
 * "Ama Serwaa!" -> "ama_serwaa". Accents are folded (NFKD + strip
 * combining marks), anything outside [a-z0-9] becomes "_", runs of "_"
 * collapse, edges are trimmed. Too-short results are padded with
 * "_user" (or fall back to "user") so the slug always satisfies
 * ^[a-z0-9_]{3,30}$; long results are truncated to 30.
 *
 * A slug that is reserved or impersonating (display name
 * "Leaderboard", or defense-in-depth if a blocked display name ever
 * reaches here) falls back to user_<random suffix>: never
 * "star_legends", never "leaderboard_user", nothing that reads as
 * the platform. The collision loop in register suffixes further.
 */
export function usernameSlug(displayName: string): string {
  const folded = displayName
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');
  let slug = folded.slice(0, 30).replace(/_+$/g, '');
  if (slug.length < 3) {
    slug = slug ? `${slug}_user` : 'user';
  }
  if (isReservedUsername(slug)) {
    slug = `user_${randomBytes(4).toString('hex')}`;
  }
  return slug;
}

/** Candidate usernames for a base slug: base, base2, base3, ... (<=30). */
export function usernameCandidate(base: string, attempt: number): string {
  if (attempt <= 1) return base;
  const suffix = String(attempt);
  return `${base.slice(0, 30 - suffix.length).replace(/_+$/g, '')}${suffix}`;
}

// ---------------------------------------------------------------- badges

export interface Badge {
  id: string;
  label: string;
  earned: boolean;
}

/**
 * Badge thresholds. Money badges are on total intended pesewas given
 * (successful only): GHc100 = 10_000, GHc500 = 50_000, GHc1000 =
 * 100_000. Count badges on successful contribution count.
 */
export function computeBadges(
  totalGivenPesewas: number,
  contributionCount: number,
): Badge[] {
  return [
    {
      id: 'first_contribution',
      label: 'First contribution',
      earned: contributionCount >= 1,
    },
    {
      id: 'total_100',
      label: 'GHc100 given',
      earned: totalGivenPesewas >= 10_000,
    },
    {
      id: 'total_500',
      label: 'GHc500 given',
      earned: totalGivenPesewas >= 50_000,
    },
    {
      id: 'total_1000',
      label: 'GHc1000 given',
      earned: totalGivenPesewas >= 100_000,
    },
    {
      id: 'count_5',
      label: '5 contributions',
      earned: contributionCount >= 5,
    },
    {
      id: 'count_10',
      label: '10 contributions',
      earned: contributionCount >= 10,
    },
  ];
}

// ------------------------------------------------------------------ stats

export interface UserStats {
  totalGivenPesewas: number;
  contributionCount: number;
  campaignsSupported: number;
  memberSince: string;
  badges: Badge[];
}

/**
 * Owner stats over ALL their successful contributions (anonymous
 * included: personal space). Intended amount, never the grossed-up
 * charge, matching campaign progress.
 */
export async function userStats(user: {
  id: string;
  createdAt: Date;
}): Promise<UserStats> {
  const [row] = await getDb()
    .select({
      totalGivenPesewas: sql<number>`coalesce(sum(${contributions.amountPesewas}), 0)::bigint`,
      contributionCount: sql<number>`count(${contributions.id})::int`,
      campaignsSupported: sql<number>`count(distinct ${contributions.campaignId})::int`,
    })
    .from(contributions)
    .where(
      and(
        eq(contributions.userId, user.id),
        eq(contributions.status, 'success'),
      ),
    );
  const totalGivenPesewas = Number(row?.totalGivenPesewas ?? 0);
  const contributionCount = Number(row?.contributionCount ?? 0);
  return {
    totalGivenPesewas,
    contributionCount,
    campaignsSupported: Number(row?.campaignsSupported ?? 0),
    memberSince: user.createdAt.toISOString(),
    badges: computeBadges(totalGivenPesewas, contributionCount),
  };
}

/**
 * Public totals for a profile: successful NON-anonymous contributions
 * only, so anonymous giving never moves a public number.
 */
export async function publicUserTotals(userId: string): Promise<{
  totalGivenPesewas: number;
  contributionCount: number;
}> {
  const [row] = await getDb()
    .select({
      totalGivenPesewas: sql<number>`coalesce(sum(${contributions.amountPesewas}), 0)::bigint`,
      contributionCount: sql<number>`count(${contributions.id})::int`,
    })
    .from(contributions)
    .where(
      and(
        eq(contributions.userId, userId),
        eq(contributions.status, 'success'),
        eq(contributions.isAnonymous, false),
      ),
    );
  return {
    totalGivenPesewas: Number(row?.totalGivenPesewas ?? 0),
    contributionCount: Number(row?.contributionCount ?? 0),
  };
}

// ------------------------------------------------------------ leaderboards

export type LeaderboardPeriod = 'all' | 'month';

export interface LeaderboardEntry {
  rank: number;
  user: {
    displayName: string;
    username: string;
    avatarUrl: string | null;
  };
  totalGivenPesewas: number;
  contributionCount: number;
}

export const LEADERBOARD_LIMIT = 50;

/**
 * Top contributors, global or for one campaign.
 *
 * Eligibility, all enforced in SQL: contribution successful, linked to
 * a user (guests never appear), not anonymous, user not opted out,
 * user active. Amount is the intended amount_pesewas.
 *
 * period=month is the current calendar month in Africa/Accra. The
 * contribution instant is coalesce(paid_at, created_at) (paid_at is
 * set when Paystack success is credited). Bounds are computed in SQL
 * with AT TIME ZONE 'Africa/Accra' so the database, not the app
 * server's timezone, decides the month edge. (Accra is UTC+0 with no
 * DST today, but the zone is named explicitly so that stays correct
 * even if that ever changes.)
 *
 * Deterministic order: total desc, count desc, earliest first
 * (in-scope) contribution asc, username asc. Rank is the 1-based
 * position in that order (ties are broken, never shared).
 */
export async function leaderboard(options: {
  period: LeaderboardPeriod;
  campaignId?: string;
}): Promise<LeaderboardEntry[]> {
  const paidInstant = sql`coalesce(${contributions.paidAt}, ${contributions.createdAt})`;
  const conditions = [
    eq(contributions.status, 'success'),
    eq(contributions.isAnonymous, false),
    eq(users.leaderboardOptOut, false),
    eq(users.isActive, true),
  ];
  if (options.campaignId) {
    conditions.push(eq(contributions.campaignId, options.campaignId));
  }
  if (options.period === 'month') {
    conditions.push(
      sql`(${paidInstant} AT TIME ZONE 'Africa/Accra') >= date_trunc('month', now() AT TIME ZONE 'Africa/Accra')`,
      sql`(${paidInstant} AT TIME ZONE 'Africa/Accra') < date_trunc('month', now() AT TIME ZONE 'Africa/Accra') + interval '1 month'`,
    );
  }

  const total = sql<number>`sum(${contributions.amountPesewas})::bigint`;
  const count = sql<number>`count(${contributions.id})::int`;
  const firstAt = sql`min(${paidInstant})`;

  const rows = await getDb()
    .select({
      displayName: users.displayName,
      username: users.username,
      avatarUrl: users.avatarUrl,
      totalGivenPesewas: total,
      contributionCount: count,
    })
    .from(contributions)
    .innerJoin(users, eq(users.id, contributions.userId))
    .where(and(...conditions))
    .groupBy(users.id, users.displayName, users.username, users.avatarUrl)
    .orderBy(desc(total), desc(count), asc(firstAt), asc(users.username))
    .limit(LEADERBOARD_LIMIT);

  return rows.map((row, index) => ({
    rank: index + 1,
    user: {
      displayName: row.displayName,
      username: row.username,
      avatarUrl: row.avatarUrl,
    },
    totalGivenPesewas: Number(row.totalGivenPesewas),
    contributionCount: Number(row.contributionCount),
  }));
}

export type { User };
