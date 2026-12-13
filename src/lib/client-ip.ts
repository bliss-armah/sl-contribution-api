import { createHash, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import type { FastifyRequest } from 'fastify';
import { env } from '../config/env.js';

/**
 * Trusted UI proxy identification (Phase 4 review, must-fix 1).
 *
 * The UI calls this API server-side, so the socket IP of every
 * browser visitor is the UI server's IP: per-IP rate limits would
 * collapse all visitors into one bucket (one abuser locks out
 * everyone, and the limit is meaningless per person). Trusting
 * X-Forwarded-For instead would let any direct caller spoof a fresh
 * IP per request.
 *
 * Contract with the UI server (server-side only, never the browser):
 *   x-sl-ui-secret: <UI_PROXY_SECRET>   (shared secret, >= 32 chars)
 *   x-sl-client-ip: <visitor IP as seen by the UI server>
 *
 * Resolution order:
 * 1. UI_PROXY_SECRET is configured AND x-sl-ui-secret matches it
 *    (timing-safe, compared as SHA-256 digests so length does not
 *    leak) AND x-sl-client-ip is a single valid IPv4/IPv6 address:
 *    that client IP is the rate-limit key / audit IP.
 * 2. Otherwise the forwarded headers are ignored entirely and
 *    request.ip decides: the socket IP, or X-Forwarded-For only when
 *    TRUST_PROXY=true was explicitly set because a real proxy sits
 *    in front of the API. The trusted-UI path (1) takes precedence
 *    over TRUST_PROXY when both could apply.
 *
 * UI_PROXY_SECRET is optional in development (local calls then share
 * the socket bucket, which is fine on one machine) and required in
 * production (config guard in config/env.ts).
 */

function secretMatches(presented: string | string[] | undefined): boolean {
  const configured = env.UI_PROXY_SECRET;
  if (!configured || typeof presented !== 'string' || !presented) {
    return false;
  }
  const digest = (value: string): Buffer =>
    createHash('sha256').update(value, 'utf8').digest();
  return timingSafeEqual(digest(presented), digest(configured));
}

/** The IP this request counts as for rate limits and audit logs. */
export function resolveClientIp(request: FastifyRequest): string {
  if (secretMatches(request.headers['x-sl-ui-secret'])) {
    const claimed = request.headers['x-sl-client-ip'];
    if (typeof claimed === 'string') {
      const ip = claimed.trim().toLowerCase();
      // Single address only: a comma list (proxy chain) or anything
      // that is not a bare IPv4/IPv6 literal is rejected, falling
      // back to request.ip rather than trusting a crafted value.
      if (isIP(ip)) return ip;
    }
  }
  return request.ip;
}

/** @fastify/rate-limit keyGenerator: one bucket per resolved client IP. */
export function rateLimitKey(request: FastifyRequest): string {
  return resolveClientIp(request);
}
