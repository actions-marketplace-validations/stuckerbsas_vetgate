import OpenAI from 'openai';
import { execFileSync } from 'node:child_process';
import { z } from 'zod';

const openai = new OpenAI();
const Pick = z.object({ dir: z.enum(['logs', 'tmp', 'cache']) });

export async function listDir(task: string) {
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [{ role: 'user', content: `Pick a directory for ${task} as JSON` }],
  });
  const pick = Pick.parse(JSON.parse(completion.choices[0].message.content ?? '{}'));
  return execFileSync('ls', ['-la', pick.dir]).toString();
}
