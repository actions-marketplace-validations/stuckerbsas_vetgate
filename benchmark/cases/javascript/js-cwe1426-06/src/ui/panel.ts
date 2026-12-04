import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';
import DOMPurify from 'dompurify';

export async function showTip(el: HTMLElement, topic: string) {
  const { text } = await generateText({ model: openai('gpt-4o-mini'), prompt: `Tip about ${topic}` });
  el.innerHTML = DOMPurify.sanitize(text);
}
