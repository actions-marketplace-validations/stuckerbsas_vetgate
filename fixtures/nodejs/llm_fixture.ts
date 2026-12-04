// FIXTURE-RULES: LLM_OUTPUT_TO_SINK
import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { generateText } from "ai";
import { execSync } from "child_process";

const openai = new OpenAI();
const anthropic = new Anthropic();

export async function runSuggestedCommand(task: string) {
  const resp = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const cmd = resp.choices[0].message.content;
  return execSync(cmd); // EXPECT: LLM_OUTPUT_TO_SINK
}

export async function answerQuery(question: string) {
  const msg = await anthropic.messages.create({ model: "claude-sonnet-5-5", max_tokens: 500,
    messages: [{ role: "user", content: `Write SQL for: ${question}` }] });
  const sql = msg.content[0].text;
  return db.query(sql); // EXPECT: LLM_OUTPUT_TO_SINK
}

export async function renderAnswer(el: HTMLElement, prompt: string) {
  const { text } = await generateText({ model, prompt });
  el.innerHTML = text; // EXPECT: LLM_OUTPUT_TO_SINK
}

export async function calc(expr: string) {
  const out = await chatModel.invoke(`Compute ${expr}`);
  return eval(out.content); // EXPECT: LLM_OUTPUT_TO_SINK
}

// ---- safe
export async function renderSafe(el: HTMLElement, prompt: string) {
  const { text } = await generateText({ model, prompt });
  el.textContent = text;
}

export async function parameterized(question: string) {
  const resp = await openai.chat.completions.create({ model: "gpt-4o", messages: [] });
  const label = resp.choices[0].message.content;
  return db.query("INSERT INTO answers(label) VALUES ($1)", [question]);
}

export async function safeVariants(el: HTMLElement, prompt: string) {
  const { text } = await generateText({ model, prompt });
  const label = text.trim();
  await db.query("INSERT INTO labels(name) VALUES ($1)", [label]);
  execFile("git", ["commit", "-m", label]);
  el.innerHTML = DOMPurify.sanitize(text);
  const plan = PlanSchema.parse(JSON.parse(text));
  eval(plan.code);
}

export async function smsNotTheLlm(client, to: string) {
  const sent = await client.messages.create({ to, body: "hi" });
  return twilioDb.query(sent.sid);
}

export function noLlm(req) {
  const cmd = req.body.cmd;
  el.innerHTML = cmd;
}

export async function allowListedAction(task: string) {
  const resp = await generateText({ model, prompt: task });
  const parsed = JSON.parse(resp.text);
  const allowed = { status: ["git", ["status"]], log: ["git", ["log", "-5"]] };
  const spec = allowed[parsed.action];
  if (spec) execFile(spec[0], spec[1]);
}

export async function extractTitle(task: string) {
  const resp = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const text = resp.choices[0].message.content;
  const jsonMatch = /\{[\s\S]*\}/.exec(text); // SAFE: regex match, not command execution
  return jsonMatch ? jsonMatch[0] : "";
}

export async function runViaRequire(task: string) {
  const resp = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const shellLine = resp.choices[0].message.content;
  return require("child_process").exec(shellLine); // EXPECT: LLM_OUTPUT_TO_SINK
}
