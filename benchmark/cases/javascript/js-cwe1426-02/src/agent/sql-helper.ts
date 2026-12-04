import Anthropic from '@anthropic-ai/sdk';
import { Pool } from 'pg';

const client = new Anthropic();
const pool = new Pool();

export async function answer(question: string) {
  const msg = await client.messages.create({
    model: 'claude-sonnet-4-5',
    max_tokens: 400,
    messages: [{ role: 'user', content: `Write SQL for: ${question}` }],
  });
  const sql = msg.content[0].type === 'text' ? msg.content[0].text : '';
  return pool.query(sql);
}
