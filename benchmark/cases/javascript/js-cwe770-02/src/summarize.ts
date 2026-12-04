import OpenAI from 'openai';
const openai = new OpenAI();

export async function summarizeAll(docs: string[]) {
  return Promise.all(
    docs.map(async (d) => {
      const r = await openai.chat.completions.create({
        model: 'gpt-4o-mini',
        messages: [{ role: 'user', content: 'Summarize: ' + d }],
      });
      return r.choices[0].message.content;
    }),
  );
}
