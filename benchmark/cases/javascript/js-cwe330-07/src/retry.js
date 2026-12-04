function backoff(attempt) {
  const base = Math.min(30000, 250 * 2 ** attempt);
  return base / 2 + Math.random() * (base / 2);
}

async function withRetry(fn, max = 5) {
  for (let i = 0; ; i++) {
    try {
      return await fn();
    } catch (e) {
      if (i >= max) throw e;
      await new Promise((r) => setTimeout(r, backoff(i)));
    }
  }
}

module.exports = { withRetry };
