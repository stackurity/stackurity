import type { ApiError } from "./api.ts";

/** Tries after a 429 before showing the error screen. */
const RATE_LIMIT_TRIES = 5;

/**
 * Seconds to wait before trying again after e, or 0 when e is not a 429 or
 * the tries are used up. Uses the server's Retry-After (the limit's window is
 * a minute), 5 s when it gave none, never more than 60 s.
 */
export function rateLimitWait(e: unknown, attempt: number): number {
  const err = e as Partial<ApiError> | null;
  if (!err || typeof err !== "object" || err.status !== 429 || attempt >= RATE_LIMIT_TRIES) return 0;
  return Math.min(Math.max(Math.ceil(err.retryAfter ?? 5), 1), 60);
}
