import type { FastifyRequest } from 'fastify';
import { getDb } from '../db/index.js';
import { auditLog } from '../db/schema.js';
import { resolveClientIp } from './client-ip.js';

/**
 * Best-effort audit trail for admin actions. A failed audit insert is
 * logged loudly but never fails the request it describes; callers
 * that must fail closed without an audit record (PII reveal) check
 * the boolean result.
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
): Promise<boolean> {
  try {
    await getDb().insert(auditLog).values({
      adminId: entry.adminId,
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      metadata: entry.metadata,
      ipAddress: resolveClientIp(request),
    });
  } catch (error) {
    request.log.error({ err: error, action: entry.action }, 'audit log write failed');
    return false;
  }
  return true;
}

/**
 * Audit entry for system events with no admin actor (e.g. a Paystack
 * webhook whose verified amount does not match what we charged).
 * admin_id stays null; metadata must carry no contributor PII, only
 * references and amounts an admin needs to investigate.
 */
export async function writeSystemAudit(
  request: FastifyRequest,
  entry: {
    action: string;
    entityType: string;
    entityId?: string;
    metadata?: Record<string, unknown>;
  },
): Promise<void> {
  try {
    await getDb().insert(auditLog).values({
      adminId: null,
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      metadata: entry.metadata,
      ipAddress: resolveClientIp(request),
    });
  } catch (error) {
    request.log.error({ err: error, action: entry.action }, 'audit log write failed');
  }
}
