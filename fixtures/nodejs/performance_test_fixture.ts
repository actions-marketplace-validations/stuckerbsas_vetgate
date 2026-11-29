// FIXTURE-RULES: DEEP_NESTING, HIGH_COMPLEXITY, NESTED_LOOP_SAME_COLLECTION, QUERY_IN_LOOP, LOOP_INVARIANT_WORK, LINEAR_LOOKUP_IN_LOOP
// DEEP_NESTING / HIGH_COMPLEXITY are focus quality; the four loop rules are focus performance.
import axios from "axios";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const ALLOWED = ["a", "b", "c"];

function deep(a: number, items: number[]) {
  if (a > 0) {
    for (const x of items) {
      while (a > 0) {
        try {
          switch (x) { // EXPECT: DEEP_NESTING
            case 1:
              a--;
          }
        } catch (e) {}
      }
    }
  }
}

function shallow(a: number) {
  if (a === 1) {} else if (a === 2) {} else if (a === 3) {} else if (a === 4) {} else if (a === 5) { if (a) {} }
}

const complex = (a: number) => { // EXPECT: HIGH_COMPLEXITY
  if (a === 1 && a > 0) return 1;
  if (a === 2 || a < 0) return 2;
  if (a === 3) return 3;
  if (a === 4) return 4;
  if (a === 5) return 5;
  if (a === 6) return 6;
  if (a === 7) return 7;
  if (a === 8) return 8;
  if (a === 9) return 9;
  if (a === 10) return 10;
  if (a === 11) return 11;
  if (a === 12) return 12;
  return a > 13 ? 13 : a ?? 14;
};

function simple(a: number) {
  return a ? 1 : 2;
}

function pairs(orders: Order[], users: User[]) {
  for (const a of orders) {
    for (const b of orders) { // EXPECT: NESTED_LOOP_SAME_COLLECTION
      if (a.id !== b.id) {}
    }
    for (const u of users) {}
  }
  orders.forEach((a) => {
    orders.forEach((b) => {}); // EXPECT: NESTED_LOOP_SAME_COLLECTION
  });
  for (let i = 0; i < orders.length; i++) {
    for (let j = i + 1; j < orders.length; j++) {} // EXPECT: NESTED_LOOP_SAME_COLLECTION
  }
}

async function nPlusOne(ids: number[], pool: any) {
  const all = await prisma.user.findMany({ where: { id: { in: ids } } });
  for (const id of ids) {
    const u = await prisma.user.findUnique({ where: { id } }); // EXPECT: QUERY_IN_LOOP
  }
  for (const id of ids) {
    const r = await fetch(`https://api.example.com/u/${id}`); // EXPECT: QUERY_IN_LOOP
  }
  for (const id of ids) {
    await axios.get(`/u/${id}`); // EXPECT: QUERY_IN_LOOP
  }
  await Promise.all(ids.map((id) => pool.query("select * from t where id = $1", [id]))); // EXPECT: QUERY_IN_LOOP
  let page = 1;
  while (page) {
    const res = await fetch(`/api?page=${page}`);
    page = 0;
  }
  for (const u of await prisma.user.findMany()) {}
  for (const batch of chunks) {
    await prisma.user.findMany({ where: { id: { in: batch } } });
  }
  for (const id of ids) {
    const o = Object.create(null);
  }
  for (const u of all) {
    const name = u.name.toUpperCase();
  }
}

function invariant(names: string[], words: string[], o: Record<string, number>) {
  let csv = "";
  for (const n of names) {
    csv += n + ",";
    const rx = new RegExp("^[a-z]+$"); // EXPECT: LOOP_INVARIANT_WORK
    const dyn = new RegExp(n);
    if (/^x/.test(n)) {}
  }
  for (let i = 0; i < Object.keys(o).length; i++) {} // EXPECT: LOOP_INVARIANT_WORK
  for (let i = 0; i < words.length; i++) {}
  return csv;
}

function lookups(items: Item[], ids: number[], name: string) {
  const seen = [];
  const set = new Set(ids);
  const picked = items.map((i) => i.id);
  for (const x of items) {
    if (ids.includes(x.id)) {} // EXPECT: LINEAR_LOOKUP_IN_LOOP
    if (seen.indexOf(x.id) === -1) seen.push(x.id); // EXPECT: LINEAR_LOOKUP_IN_LOOP
    if (picked.includes(x.id)) {} // EXPECT: LINEAR_LOOKUP_IN_LOOP
    if (set.has(x.id)) {}
    if (name.includes("a")) {}
    if (ALLOWED.includes(x.kind)) {}
  }
  if (ids.includes(3)) {}
  const top: string[] = [];
  for (const x of items) {
    if (top.length < 5 && !top.includes(x.name)) top.push(x.name);
  }
}
