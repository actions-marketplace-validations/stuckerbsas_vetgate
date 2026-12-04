import OpenAI from 'openai';
import { execSync } from 'node:child_process';

const openai = new OpenAI();

export async function runSuggested(task: string) {
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [{ role: 'user', content: `Give one shell command to ${task}` }],
  });
  const cmd = completion.choices[0].message.content ?? '';
  return execSync(cmd).toString();
}
