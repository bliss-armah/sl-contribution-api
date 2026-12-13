/**
 * In-memory fixed-window limiter for per-phone contribute abuse limits.
 * The per-IP limit is @fastify/rate-limit; there is no equivalent
 * keyed-by-body-field plugin in the stack, so this is a small Map.
 *
 * v1 caveat (documented in README): state is per-process. With more
 * than one API instance the effective limit multiplies by instance
 * count. Move to a shared store before scaling out.
 */
interface Window {
  count: number;
  windowStartMs: number;
}

const windows = new Map<string, Window>();
const HOUR_MS = 60 * 60 * 1000;
// Bound memory: prune expired windows opportunistically.
const PRUNE_THRESHOLD = 10_000;

/**
 * Record one attempt for `key`; returns true when it is within
 * `maxPerHour`, false when the limit is exceeded (attempt still
 * counted, so hammering does not reset the window).
 */
export function recordAttempt(key: string, maxPerHour: number): boolean {
  const now = Date.now();
  if (windows.size > PRUNE_THRESHOLD) {
    for (const [k, w] of windows) {
      if (now - w.windowStartMs >= HOUR_MS) windows.delete(k);
    }
  }
  const existing = windows.get(key);
  if (!existing || now - existing.windowStartMs >= HOUR_MS) {
    windows.set(key, { count: 1, windowStartMs: now });
    return true;
  }
  existing.count += 1;
  return existing.count <= maxPerHour;
}
