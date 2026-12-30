export class CallError extends Error {
  constructor(message, { status = null, retryAfter = null, cause } = {}) {
    super(message, { cause });
    this.name = 'CallError';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

// No status means a timeout or dropped connection.
const retryable = (error) =>
  error instanceof CallError
  && (error.status === null || error.status === 408 || error.status === 429 || error.status >= 500);

const MAX_WAIT_MS = 30_000;

/**
 * Run `fn`, retrying only failures that can clear up on their own.
 * Use it for reads. Writes must check for an existing result instead.
 */
export async function withRetry(fn, {
  attempts = 4,
  baseMs = 500,
  sleep = (ms) => new Promise((done) => setTimeout(done, ms)),
  onRetry = () => {},
} = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn(attempt);
    } catch (error) {
      if (attempt >= attempts || !retryable(error)) throw error;
      const wait = error.retryAfter !== null
        ? error.retryAfter * 1000
        : baseMs * 2 ** (attempt - 1) * (1 + Math.random() / 4);
      if (wait > MAX_WAIT_MS) throw error;
      onRetry({ attempt, wait, error });
      await sleep(wait);
    }
  }
}
