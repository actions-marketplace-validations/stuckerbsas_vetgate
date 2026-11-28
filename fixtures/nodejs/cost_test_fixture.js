// FIXTURE-RULES: PAID_API_UNBOUNDED, SELF_RECURSION
const OpenAI = require("openai");
const openai = new OpenAI();

async function geocodeAll(addresses) {
  for (const a of addresses) {
    await fetch(`https://maps.googleapis.com/maps/api/geocode/json?address=${a}`); // EXPECT: PAID_API_UNBOUNDED
  }
  return Promise.all(addresses.map((a) => openai.chat.completions.create({ model: "x", messages: [a] }))); // EXPECT: PAID_API_UNBOUNDED
}

async function summarize(text) {
  return openai.chat.completions.create({ model: "x", messages: [text] }); // SAFE: single call
}

function walk(node) {
  if (!node) return 0;
  return 1 + walk(node.left) + walk(node.right); // EXPECT: SELF_RECURSION
}

function sum(list) {
  return list.reduce((a, b) => a + b, 0); // SAFE: no self call
}

setInterval(() => fetch("https://api.openai.com/v1/models"), 1000); // EXPECT: PAID_API_UNBOUNDED
