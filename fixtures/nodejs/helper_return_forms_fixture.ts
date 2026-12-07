// FIXTURE-RULES: PATH_TRAVERSAL, REGEX_INJECTION
// FIXTURE-MIN-SEVERITY: medium
// A same-file helper that returns the contained path (or null), a prefix held in a const, and a regex escaper whose pattern lives in a module constant.
import fs from 'node:fs';
import path from 'node:path';
const ROOT = path.resolve('./s');
const META = /[.*+?^${}()|[\]\\]/g;
function esc(s: string): string { return s.replace(META, '\\$&'); }
function locA(b: string): string | null { const c = path.resolve(ROOT, b); const prefix = ROOT + path.sep; if (!c.startsWith(prefix)) { return null; } return c; }
function locBad(b: string): string | null { const c = path.resolve(ROOT, b); const prefix = ROOT; if (!c.startsWith(prefix)) { return null; } return c; }
export function ok(ctx: any) { const t = locA(ctx.params.x); if (t === null) return; fs.createReadStream(t); }
export function bad(ctx: any) { const t = locBad(ctx.params.x); if (t === null) return; fs.createReadStream(t); } // EXPECT: PATH_TRAVERSAL
export function rxOk(ctx: any) { return new RegExp(esc(String(ctx.query.q))).test('x'); }
export function rxBad(ctx: any) { return new RegExp(String(ctx.query.q)).test('x'); } // EXPECT: REGEX_INJECTION
