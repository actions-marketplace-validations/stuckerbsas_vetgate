// FIXTURE-RULES: PAID_API_UNBOUNDED
// A memo store counts only when a lookup on it guards the paid call, not when a name merely contains the word.
import OpenAI from 'openai';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const summaryCache = new Map<string, string>();
const cacheKeyFor = (id: string) => 'summary:' + id;

// ---- bad: `cacheKeyFor` only builds a save key, nothing is looked up before the call
export async function summarizeAll(items: { id: string; body: string }[], save: (k: string, s: string) => Promise<void>) {
  for (const it of items) {
    const c = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: it.body }] }); // EXPECT: PAID_API_UNBOUNDED
    await save(cacheKeyFor(it.id), c.choices[0]?.message?.content ?? '');
  }
}

// ---- good: the store lookup guards the call
export async function summarizeCached(items: { body: string }[]) {
  for (const it of items) {
    if (summaryCache.has(it.body)) continue;
    const c = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: it.body }] });
    summaryCache.set(it.body, c.choices[0]?.message?.content ?? '');
  }
}
