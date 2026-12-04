const Anthropic = require('@anthropic-ai/sdk');
const anthropic = new Anthropic();
const queue = [];

setInterval(async () => {
  const next = queue.shift();
  if (!next) return;
  const msg = await anthropic.messages.create({
    model: 'claude-3-5-haiku-latest',
    max_tokens: 256,
    messages: [{ role: 'user', content: next }],
  });
  console.error(msg.id);
}, 1000);

module.exports = { queue };
