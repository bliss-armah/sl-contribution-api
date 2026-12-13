import type { FastifyRequest } from 'fastify';
import { getDb } from '../db/index.js';
import { auditLog } from '../db/schema.js';

/**
 * Best-effort audit trail for admin actions. A failed audit insert is
 * logged loudly but never fails the request it describes.
 */
export async function writeAudit(
  request: FastifyRequest,
  entry: {
    adminId: string;
    action: string;
    entityType: string;
    entityId?: string;
    metadata?: Record<string, unknown>;
  },
): Promise<void> {
  try {
    await getDb().insert(auditLog).values({
      adminId: entry.adminId,
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      metadata: entry.metadata,
      ipAddress: request.ip,
    });
  } catch (error) {
    request.log.error({ err: error, action: entry.action }, 'audit log write failed');
  }
}
