import OpenAI from 'openai';
import pLimit from 'p-limit';

const openai = new OpenAI();
const limit = pLimit(3);
const MAX_DOCS = 20;

export async function summarizeAll(docs: string[]) {
  return Promise.all(
    docs.slice(0, MAX_DOCS).map((d) =>
      limit(async () => {
        const r = await openai.chat.completions.create({
          model: 'gpt-4o-mini',
          messages: [{ role: 'user', content: 'Summarize: ' + d }],
        });
        return r.choices[0].message.content;
      }),
    ),
  );
}
