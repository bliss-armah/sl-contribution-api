import { z } from 'zod';

/**
 * Shared limit/offset pagination for admin lists. Default 50, max 200:
 * an admin list is a harvesting surface, so page size is bounded no
 * matter what the client asks for (values above the max are clamped,
 * not honoured; non-numeric/negative values are a 400).
 */
export const paginationQuery = z.object({
  limit: z.coerce.number().int().min(1).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export interface Pagination {
  limit: number;
  offset: number;
}

export const MAX_PAGE_LIMIT = 200;
/** Offset cap: deep-offset scans are bounded like page size. */
export const MAX_PAGE_OFFSET = 100_000;

export function parsePagination(query: unknown): Pagination {
  const parsed = paginationQuery.parse(query ?? {});
  return {
    limit: Math.min(parsed.limit, MAX_PAGE_LIMIT),
    offset: Math.min(parsed.offset, MAX_PAGE_OFFSET),
  };
}
