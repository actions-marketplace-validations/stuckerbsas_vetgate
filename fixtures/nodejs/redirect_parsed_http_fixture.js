// FIXTURE-RULES: OPEN_REDIRECT
// Express / Fastify / Next.js API routes: JSON.parse of request data, property used as the redirect target.
const express = require("express");
const app = express();

app.get("/e1", (req, res) => {
  const state = JSON.parse(req.query.state);
  res.redirect(state.returnTo); // EXPECT: OPEN_REDIRECT
});

app.get("/e2", (req, res) => {
  const { next } = JSON.parse(req.query.state);
  res.redirect(302, next || "/"); // EXPECT: OPEN_REDIRECT
});

app.get("/e3", (req, res) => {
  const st = JSON.parse(decodeURIComponent(req.query.state));
  res.redirect(st?.back ?? "/home"); // EXPECT: OPEN_REDIRECT
});

app.get("/e4", (req, res) => {
  const st = JSON.parse(req.cookies.flow);
  res.redirect(st.returnTo || "/"); // EXPECT: OPEN_REDIRECT
});

app.post("/e5", (req, res) => {
  const data = JSON.parse(req.body.payload);
  res.setHeader("Location", data.url); // EXPECT: OPEN_REDIRECT
  res.statusCode = 302;
  res.end();
});

app.get("/e6", (req, res) => {
  const st = JSON.parse(req.query.state);
  const target = st.returnTo;
  res.redirect(target); // EXPECT: OPEN_REDIRECT
});

app.get("/s1", (req, res) => {
  const st = JSON.parse(req.query.state);
  const u = new URL(st.returnTo, "https://app.example.com");
  if (u.origin !== "https://app.example.com") return res.redirect("/");
  res.redirect(u.pathname);
});

app.get("/s2", (req, res) => {
  const st = JSON.parse(req.query.state);
  if (!st.returnTo.startsWith("/") || st.returnTo.startsWith("//")) return res.redirect("/");
  res.redirect(st.returnTo);
});

app.get("/s3", (req, res) => {
  const st = JSON.parse(req.query.state);
  console.log(st.returnTo);
  res.redirect("/done");
});

// Fastify
async function fastifyRoutes(fastify) {
  fastify.get("/f1", async (request, reply) => {
    const st = JSON.parse(request.query.state);
    return reply.redirect(st.returnTo); // EXPECT: OPEN_REDIRECT
  });
  fastify.get("/f2", async (request, reply) => {
    const st = JSON.parse(request.query.state);
    const allowed = new Set(["https://app.example.com"]);
    if (!allowed.has(new URL(st.returnTo).origin)) return reply.code(400).send();
    return reply.redirect(st.returnTo);
  });
}

// Next.js API route
export default function handler(req, res) {
  const st = JSON.parse(req.query.state);
  res.redirect(307, st.returnTo); // EXPECT: OPEN_REDIRECT
}

export function safeHandler(req, res) {
  const st = JSON.parse(req.query.state);
  const to = st.returnTo;
  if (typeof to === "string" && to.startsWith("/") && !to.startsWith("//")) {
    return res.redirect(307, to);
  }
  res.redirect(307, "/");
}
