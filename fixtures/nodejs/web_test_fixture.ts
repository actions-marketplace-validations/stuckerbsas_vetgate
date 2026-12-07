// FIXTURE-RULES: PATH_TRAVERSAL, SSRF, OPEN_REDIRECT, XSS_RAW_HTML, PROTOTYPE_POLLUTION, EXCEPTION_DETAILS_IN_RESPONSE
import express, { Request, Response } from "express";
import fs from "fs";
import path from "path";
import axios from "axios";
import _ from "lodash";
import { NextRequest, NextResponse } from "next/server";

const router = express.Router();
const BASE = "/srv/files";

// ---------------- PATH_TRAVERSAL
router.get("/file", (req: Request, res: Response) => {
  const p = path.join(BASE, req.query.name as string);
  res.send(fs.readFileSync(p, "utf8")); // EXPECT: PATH_TRAVERSAL
});

router.get("/download/:name", (req, res) => {
  res.download(path.join(BASE, req.params.name)); // EXPECT: PATH_TRAVERSAL
});

router.get("/safe-file", (req, res) => {
  const p = path.join(BASE, path.basename(String(req.query.name)));
  res.send(fs.readFileSync(p, "utf8")); // SAFE: basename
});

router.get("/safe-root", (req, res) => {
  res.sendFile(String(req.query.name), { root: BASE }); // SAFE: root option
});

router.get("/safe-contained", (req, res) => {
  const full = path.resolve(BASE, String(req.query.name));
  if (!full.startsWith(BASE)) return res.status(400).end();
  res.send(fs.readFileSync(full)); // EXPECT: PATH_TRAVERSAL (startsWith(BASE) without a separator also matches /srv/files-evil)
});

// ---------------- SSRF
router.post("/fetch", async (req, res) => {
  const r = await fetch(req.body.url); // EXPECT: SSRF
  res.json(await r.json());
});

router.post("/proxy", async (req, res) => {
  const { data } = await axios.get(`${req.query.target}/status`); // EXPECT: SSRF
  res.json(data);
});

router.get("/safe-fetch", async (req, res) => {
  const r = await fetch(`https://api.example.com/users/${encodeURIComponent(String(req.query.id))}`); // SAFE: fixed host
  res.json(await r.json());
});

// ---------------- OPEN_REDIRECT
router.get("/go", (req, res) => {
  res.redirect(req.query.next as string); // EXPECT: OPEN_REDIRECT
});

router.get("/safe-go", (req, res) => {
  const next = String(req.query.next);
  if (!next.startsWith("/") || next.startsWith("//")) return res.redirect("/");
  res.redirect(next);
});

export async function GET(request: NextRequest) {
  const to = request.nextUrl.searchParams.get("to");
  return NextResponse.redirect(new URL(to!)); // EXPECT: OPEN_REDIRECT
}

// ---------------- XSS_RAW_HTML (server)
router.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`); // EXPECT: XSS_RAW_HTML
});

router.get("/safe-hello", (req, res) => {
  res.json({ hello: req.query.name }); // SAFE: JSON
});

// ---------------- PROTOTYPE_POLLUTION
router.post("/settings", (req, res) => {
  const settings = {};
  _.merge(settings, req.body); // EXPECT: PROTOTYPE_POLLUTION
  res.json(settings);
});

router.post("/set", (req, res) => {
  const store: any = {};
  const { section, key, value } = req.body;
  store[section][key] = value; // EXPECT: PROTOTYPE_POLLUTION
  res.end();
});

// ---------------- EXCEPTION_DETAILS_IN_RESPONSE
router.get("/boom", async (req, res) => {
  try {
    await doWork();
  } catch (err: any) {
    res.status(500).send(err.stack); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
  }
});

router.get("/boom-msg", async (req, res) => {
  try {
    await doWork();
  } catch (e: any) {
    res.status(500).json({ error: e.message }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
  }
});

router.get("/safe-boom", async (req, res) => {
  try {
    await doWork();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Internal error" });
  }
});

async function doWork() {}
export default router;
