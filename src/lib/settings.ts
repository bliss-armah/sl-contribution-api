import { eq } from 'drizzle-orm';
import { getDb } from '../db/index.js';
import { auditLog, platformSettings } from '../db/schema.js';

/**
 * Platform settings (Phase 3 kill switch). Stored as key/value jsonb;
 * an absent row means the default. For contributions the default is
 * ENABLED, so a fresh deploy (or a settings table that was never
 * touched) accepts contributions exactly as Phase 2 did. A row that
 * exists but is malformed (not a bare boolean) fails CLOSED (paused)
 * and is audit-flagged: a corrupt kill-switch value must never read
 * as "open".
 */
export const CONTRIBUTIONS_ENABLED_KEY = 'contributions_enabled';

const MALFORMED_AUDIT_THROTTLE_MS = 60 * 60 * 1000;
let lastMalformedAuditAt = 0;

export async function getContributionsEnabled(): Promise<boolean> {
  const [row] = await getDb()
    .select({ value: platformSettings.value })
    .from(platformSettings)
    .where(eq(platformSettings.key, CONTRIBUTIONS_ENABLED_KEY))
    .limit(1);
  if (!row) return true;
  if (typeof row.value === 'boolean') return row.value;
  // Malformed value: fail closed and flag it for admins. Auditing is
  // throttled per process so the public GET /settings cannot flood
  // the audit log while the value stays malformed.
  const now = Date.now();
  if (now - lastMalformedAuditAt > MALFORMED_AUDIT_THROTTLE_MS) {
    lastMalformedAuditAt = now;
    try {
      await getDb().insert(auditLog).values({
        adminId: null,
        action: 'settings.malformed_value',
        entityType: 'platform_settings',
        metadata: {
          key: CONTRIBUTIONS_ENABLED_KEY,
          valueType: Array.isArray(row.value) ? 'array' : typeof row.value,
          effect: 'contributions_paused_fail_closed',
        },
      });
    } catch {
      // The fail-closed answer stands even if the audit write fails.
    }
  }
  return false;
}

export async function setContributionsEnabled(
  enabled: boolean,
  adminId: string,
): Promise<void> {
  await getDb()
    .insert(platformSettings)
    .values({
      key: CONTRIBUTIONS_ENABLED_KEY,
      value: enabled,
      updatedByAdminId: adminId,
    })
    .onConflictDoUpdate({
      target: platformSettings.key,
      set: { value: enabled, updatedByAdminId: adminId, updatedAt: new Date() },
    });
}
