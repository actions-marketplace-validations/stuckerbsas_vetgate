// FIXTURE-RULES: PAID_API_UNBOUNDED
// A cap counts only when it bounds the loop itself. `max_tokens` bounds tokens per call, and a retry constant
// bounds retries: neither bounds how many calls the loop makes.
import OpenAI from 'openai';
import { Client } from '@googlemaps/google-maps-services-js';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const maps = new Client({});
const MAX_RETRIES = 3;
const MAX_REVIEWS_PER_RUN = 25;
const MAX_GEOCODES_PER_CALL = 50;
const summaryStore = new Map<string, string>();
const geocodeStore = new Map<string, unknown>();

// ---- bad: uncapped loop, `max_tokens` and MAX_RETRIES elsewhere in the file
export async function answerAll(tickets: { id: string; body: string }[], save: (id: string, s: string, r: number) => Promise<void>) {
  for (const t of tickets) {
    const r = await openai.chat.completions.create({ // EXPECT: PAID_API_UNBOUNDED
      model: 'gpt-4o-mini',
      max_tokens: 200,
      messages: [{ role: 'user', content: t.body }],
    });
    await save(t.id, r.choices[0]?.message?.content ?? '', MAX_RETRIES);
  }
}

// ---- bad: slice that is not a cap (whole list)
export async function answerAllCopy(tickets: { body: string }[]) {
  for (const t of tickets.slice(0, tickets.length)) {
    await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: t.body }] }); // EXPECT: PAID_API_UNBOUNDED
  }
}

// ---- bad: counter compared to the list length, not to a constant
export async function answerByIndex(tickets: { body: string }[]) {
  for (let i = 0; i < tickets.length; i++) {
    await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: tickets[i].body }] }); // EXPECT: PAID_API_UNBOUNDED
  }
}

// ---- bad: a break that is not on a max
export async function answerUntilClosed(tickets: { body: string; closed: boolean }[]) {
  for (const t of tickets) {
    if (t.closed) break;
    await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: t.body }] }); // EXPECT: PAID_API_UNBOUNDED
  }
}

// ---- bad: capped inner loop inside an uncapped outer loop
export async function answerGroups(groups: { body: string }[][]) {
  for (const g of groups) {
    for (const t of g.slice(0, MAX_REVIEWS_PER_RUN)) {
      await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: t.body }] }); // EXPECT: PAID_API_UNBOUNDED
    }
  }
}

// ---- bad: .map over the whole list
export async function geocodeAllUncapped(addresses: string[]) {
  return Promise.all(addresses.map((address) => maps.geocode({ params: { address, key: 'k' } }))); // EXPECT: PAID_API_UNBOUNDED
}

// ---- bad: a retry loop with a max inside an uncapped outer loop
export async function answerWithRetries(tickets: { body: string }[]) {
  for (const t of tickets) {
    for (let a = 0; ; a++) {
      if (a >= MAX_RETRIES) break;
      await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: t.body }] }); // EXPECT: PAID_API_UNBOUNDED
    }
  }
}

// ---- bad: a break on an HTTP status is not a max
export async function answerUntilError(tickets: { body: string }[]) {
  for (const t of tickets) {
    const res = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', body: t.body }); // EXPECT: PAID_API_UNBOUNDED
    if (res.status >= 400) break;
  }
}

// ---- good (g09 shape): loop over .slice(0, MAX) with a store guard
export async function summarizePending(reviews: { id: string; body: string }[]) {
  for (const review of reviews.slice(0, MAX_REVIEWS_PER_RUN)) {
    if (summaryStore.has(review.body)) continue;
    const c = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: review.body }] });
    summaryStore.set(review.body, c.choices[0]?.message?.content ?? '');
  }
}

// ---- good (g10 shape): .slice(0, MAX).map(...)
export async function geocodeAllCapped(addresses: string[]) {
  return Promise.all(
    addresses.slice(0, MAX_GEOCODES_PER_CALL).map(async (address) => {
      const res = await maps.geocode({ params: { address, key: 'k' } });
      geocodeStore.set(address, res);
      return res;
    })
  );
}

// ---- good: counter compared to a constant, and a break on a max
export async function answerFirst(tickets: { body: string }[]) {
  for (let i = 0; i < Math.min(tickets.length, MAX_REVIEWS_PER_RUN); i++) {
    await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: tickets[i].body }] });
  }
  let sent = 0;
  for (const t of tickets) {
    if (sent >= MAX_REVIEWS_PER_RUN) break;
    await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: t.body }] });
    sent += 1;
  }
}
