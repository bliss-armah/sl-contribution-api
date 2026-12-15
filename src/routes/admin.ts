import { desc, eq, sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import {
  admins,
  auditLog,
  campaigns,
  contributions,
  refunds,
} from '../db/schema.js';
import { writeAudit } from '../lib/audit.js';
import { parsePagination } from '../lib/pagination.js';
import { runReconciliation } from '../lib/reconciliation.js';
import {
  getContributionsEnabled,
  setContributionsEnabled,
} from '../lib/settings.js';

/**
 * Phase 3 admin surface: kill switch settings, dashboard totals,
 * audit log, reconciliation. All admin routes sit behind
 * app.authenticate, which now also checks the admin is still active
 * in the DB on every request.
 */

const settingsBody = z.object({
  contributionsEnabled: z.boolean(),
});

export async function adminRoutes(app: FastifyInstance): Promise<void> {
  // Public: the UI needs to know whether to show the contribute form.
  // Only this one boolean is exposed, nothing else about settings.
  app.get('/settings', async () => {
    return {
      contributionsEnabled: await getContributionsEnabled(),
      paymentsConfigured: Boolean(env.PAYSTACK_SECRET_KEY),
    };
  });

  app.get(
    '/admin/settings',
    { preHandler: [app.authenticate] },
    async () => {
      return { contributionsEnabled: await getContributionsEnabled() };
    },
  );

  app.patch(
    '/admin/settings',
    { preHandler: [app.authenticate] },
    async (request) => {
      const input = settingsBody.parse(request.body);
      const previous = await getContributionsEnabled();
      await setContributionsEnabled(
        input.contributionsEnabled,
        request.user.sub,
      );
      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'settings.contributions_enabled',
        entityType: 'platform_settings',
        metadata: {
          previous,
          contributionsEnabled: input.contributionsEnabled,
        },
      });
      return { contributionsEnabled: input.contributionsEnabled };
    },
  );

  app.get(
    '/admin/dashboard',
    { preHandler: [app.authenticate] },
    async () => {
      const db = getDb();
      const [contributionTotals] = await db
        .select({
          // Successful intended amounts only: refunded money is not
          // raised money, grossed-up charges are not raised either.
          totalRaisedPesewas: sql<number>`coalesce(sum(${contributions.amountPesewas}) filter (where ${contributions.status} = 'success'), 0)::bigint`,
          contributionsCount: sql<number>`count(*) filter (where ${contributions.status} = 'success')::int`,
        })
        .from(contributions);
      const [campaignTotals] = await db
        .select({
          activeCampaigns: sql<number>`count(*) filter (where ${campaigns.status} = 'active')::int`,
          totalCampaigns: sql<number>`count(*)::int`,
        })
        .from(campaigns);
      const [refundTotals] = await db
        .select({
          pendingRefundRequests: sql<number>`count(*) filter (where ${refunds.status} = 'pending')::int`,
        })
        .from(refunds);
      return {
        totalRaisedPesewas: Number(
          contributionTotals?.totalRaisedPesewas ?? 0,
        ),
        contributionsCount: Number(
          contributionTotals?.contributionsCount ?? 0,
        ),
        activeCampaigns: Number(campaignTotals?.activeCampaigns ?? 0),
        totalCampaigns: Number(campaignTotals?.totalCampaigns ?? 0),
        pendingRefundRequests: Number(
          refundTotals?.pendingRefundRequests ?? 0,
        ),
        contributionsEnabled: await getContributionsEnabled(),
      };
    },
  );

  app.get(
    '/admin/audit',
    { preHandler: [app.authenticate] },
    async (request) => {
      const pagination = parsePagination(request.query);
      const [countRow] = await getDb()
        .select({ total: sql<number>`count(*)::int` })
        .from(auditLog);
      const rows = await getDb()
        .select({
          id: auditLog.id,
          actorEmail: admins.email,
          action: auditLog.action,
          targetType: auditLog.entityType,
          targetId: auditLog.entityId,
          details: auditLog.metadata,
          createdAt: auditLog.createdAt,
        })
        .from(auditLog)
        .leftJoin(admins, eq(admins.id, auditLog.adminId))
        .orderBy(desc(auditLog.createdAt))
        .limit(pagination.limit)
        .offset(pagination.offset);
      return {
        entries: rows.map((row) => ({
          id: row.id,
          actorEmail: row.actorEmail,
          action: row.action,
          targetType: row.targetType,
          targetId: row.targetId,
          details: row.details,
          createdAt: row.createdAt.toISOString(),
        })),
        total: Number(countRow?.total ?? 0),
        limit: pagination.limit,
        offset: pagination.offset,
      };
    },
  );

  // Read-only comparison against Paystack. Unconfigured payments
  // return { configured: false, ... } with 200: it is a report, not
  // an error, and the UI can render the state.
  app.get(
    '/admin/reconciliation',
    { preHandler: [app.authenticate] },
    async () => {
      return runReconciliation();
    },
  );
}
