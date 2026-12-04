import Anthropic from '@anthropic-ai/sdk';
import { Pool } from 'pg';

const client = new Anthropic();
const pool = new Pool();

export async function lookup(question: string) {
  const msg = await client.messages.create({
    model: 'claude-sonnet-4-5',
    max_tokens: 100,
    messages: [{ role: 'user', content: `Extract the customer email from: ${question}` }],
  });
  const email = msg.content[0].type === 'text' ? msg.content[0].text : '';
  return pool.query('SELECT id, name FROM customers WHERE email = $1', [email]);
}
