export class CallError extends Error {
  constructor(message, { status = null, retryAfter = null, cause } = {}) {
    super(message, { cause });
    this.name = 'CallError';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

// No status means a timeout or dropped connection.
export const isRetryable = (status) => status === null || status === 408 || status === 429 || status >= 500;

// Produck's limits reset within about a minute.
const MAX_WAIT_MS = 65_000;

/**
 * Run `fn`, retrying only failures that can clear up on their own.
 * Use it for reads. Writes must check for an existing result instead.
 * Aborting `signal` stops further attempts.
 */
export async function withRetry(fn, {
  attempts = 5,
  baseMs = 500,
  sleep = (ms) => new Promise((done) => setTimeout(done, ms)),
  onRetry = () => {},
  signal,
} = {}) {
  for (let attempt = 1; ; attempt++) {
    // Not a CallError, so a stopped scan is never retried.
    signal?.throwIfAborted();
    try {
      return await fn(attempt);
    } catch (error) {
      if (attempt >= attempts || !(error instanceof CallError && isRetryable(error.status))) throw error;
      const wait = error.retryAfter !== null
        ? error.retryAfter * 1000 + Math.random() * 500
        : baseMs * 2 ** (attempt - 1) * (1 + Math.random() / 4);
      if (wait > MAX_WAIT_MS) throw error;
      onRetry({ attempt, wait, error });
      await sleep(wait);
    }
  }
}
