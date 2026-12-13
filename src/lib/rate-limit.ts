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

/**
 * Per-account failure throttle (Phase 4 review, must-fix 1). IP
 * limits alone do not stop credential stuffing against one account
 * from many IPs (or, behind the UI proxy, one shared bucket), so
 * login failures are also counted per normalized email: after
 * `maxFailures` failures inside `windowMs` the account key is
 * throttled (429, generic) until the window passes. Failures are
 * recorded for unknown emails too, keyed by the presented string,
 * so throttling reveals nothing about whether the account exists.
 * A success clears the key. Same per-process v1 caveat as above.
 * Also used for per-user claim / password-change failures.
 */
const failureWindows = new Map<string, Window>();

function pruneFailures(now: number, windowMs: number): void {
  if (failureWindows.size > PRUNE_THRESHOLD) {
    for (const [k, w] of failureWindows) {
      if (now - w.windowStartMs >= windowMs) failureWindows.delete(k);
    }
  }
}

/** True when `key` already has >= maxFailures failures in the window. */
export function isFailureThrottled(
  key: string,
  maxFailures: number,
  windowMs: number,
): boolean {
  const now = Date.now();
  pruneFailures(now, windowMs);
  const existing = failureWindows.get(key);
  if (!existing || now - existing.windowStartMs >= windowMs) return false;
  return existing.count >= maxFailures;
}

/** Record one failure for `key` (starts a fresh window when expired). */
export function recordFailure(key: string, windowMs: number): void {
  const now = Date.now();
  pruneFailures(now, windowMs);
  const existing = failureWindows.get(key);
  if (!existing || now - existing.windowStartMs >= windowMs) {
    failureWindows.set(key, { count: 1, windowStartMs: now });
    return;
  }
  existing.count += 1;
}

/** Clear `key` after a success so a legitimate user starts clean. */
export function clearFailures(key: string): void {
  failureWindows.delete(key);
}
